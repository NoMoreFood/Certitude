//
// Copyright (c) Bryan Berns.
// Licensed under GPLv3. See LICENSE.md.
//

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Threading;

namespace Certitude
{
    internal static partial class WorkflowChecks
    {
        private static void Reject<T>(Action action, string message) where T : Exception
        {
            try { action(); }
            catch (T) { return; }
            throw new InvalidOperationException(message);
        }

        private static void CheckTransfers()
        {
            // Exercise Windows store operations without installing any certificates on the computer.
            using var from = CertificateValidation.OpenMemoryStore();
            using var to = CertificateValidation.OpenMemoryStore();
            using var source = new X509Store(from.DangerousGetHandle());
            using var target = new X509Store(to.DangerousGetHandle());
            using var ca = new X509Certificate2(fixtures["ca"]);
            using var leaf = new X509Certificate2(fixtures["sample"]);
            source.Add(ca);
            source.Add(leaf);
            target.Add(ca);
            var first = CertificateUtilities.Describe(ca);
            var second = CertificateUtilities.Describe(leaf);

            // Skip existing destinations, ignore repeated selections and move only the verified copy.
            var report = CertificateUtilities.Transfer(source, target, [first, second, second], true, default);
            var retained = source.Certificates;
            var copied = target.Certificates;
            try
            {
                Assert(retained.Count == 1 && retained[0].Thumbprint == first.Thumbprint && copied.Count == 2 &&
                    copied.Cast<X509Certificate2>().Any(item => item.Thumbprint == second.Thumbprint) &&
                    report.Contains("Already in the destination") && report.Contains(second.Thumbprint + ": Moved"),
                    "A move lost an existing source or failed to copy the selected certificate. " + report);
            }
            finally
            {
                foreach (var item in retained) item.Dispose();
                foreach (var item in copied) item.Dispose();
            }
            report = CertificateUtilities.Transfer(source, target, [second], false, default);
            Assert(report.Contains("no longer in this store"), "A stale selection was copied. " + report);
        }

        private static void CheckReleasePaths(string repository)
        {
            var output = Path.Combine(repository, "Build", "Temp", "CrlWorkflowChecks", "files");
            Directory.CreateDirectory(output);
            CheckTransfers();

            // Public PEM inspection must consume the whole bundle and never accept a mislabeled key container.
            string Pem(string label, byte[] bytes) => "-----BEGIN " + label + "-----\r\n" +
                Convert.ToBase64String(bytes, Base64FormattingOptions.InsertLineBreaks) +
                "\r\n-----END " + label + "-----\r\n";
            int BundleCount(byte[] bytes)
            {
                using var file = new CertificateFile(CertificateUtilities.DecodePublicPem(bytes), null,
                    CancellationToken.None, OidNames.Windows);
                return file.Rows.Count;
            }
            var certificate = Pem("CERTIFICATE", fixtures["ca"]);
            var bundle = Encoding.ASCII.GetBytes(certificate + Pem("CERTIFICATE", fixtures["sample"]));
            Assert(BundleCount(bundle) == 2, "A public PEM bundle must retain both certificates.");
            var chain = Encoding.ASCII.GetBytes(Pem("PKCS7", CertificateUtilities.DecodePublicPem(bundle)));
            Assert(BundleCount(chain) == 2, "A PKCS #7 PEM chain must retain both certificates.");
            foreach (var encoding in new[] { new UTF8Encoding(true), Encoding.Unicode, Encoding.BigEndianUnicode })
            {
                var encoded = encoding.GetPreamble().Concat(encoding.GetBytes(Encoding.ASCII.GetString(bundle))).ToArray();
                Assert(BundleCount(encoded) == 2,
                    "A byte-order mark must not bypass complete PEM bundle inspection.");
            }
            foreach (var malformed in new[] { certificate + "-----BEGIN CERTIFICATE-----\r\nAA==",
                certificate + "trailing garbage", certificate + Pem("PRIVATE KEY", new byte[] { 1, 2, 3 }),
                Pem("PKCS7", fixtures["ca"]) })
                Reject<ArgumentException>(() => CertificateUtilities.DecodePublicPem(
                    Encoding.ASCII.GetBytes(malformed)),
                    "A malformed or mislabeled public PEM bundle was silently accepted.");
            using (var publicCertificate = new X509Certificate2(fixtures["ca"]))
            {
                var pfx = publicCertificate.Export(X509ContentType.Pkcs12, "");

                // Windows import accepts trailing objects after both definite and streaming containers.
                foreach (var encoded in new[] { pfx, CertificateUtilities.DecodePublicPem(bundle) })
                {
                    var start = 0;
                    OidNames.ReadElement(encoded, ref start, encoded.Length, out var end);
                    var streaming = new byte[] { 0x30, 0x80 }.Concat(encoded.Skip(start).Take(end - start))
                        .Concat(new byte[] { 0, 0 }).ToArray();
                    foreach (var container in new[] { encoded, streaming })
                    {
                        Assert(BundleCount(container) == (encoded == pfx ? 1 : 2),
                            "A valid certificate container lost members.");
                        Reject<ArgumentException>(() => BundleCount(container.Concat(fixtures["ca"]).ToArray()),
                            "An import silently discarded data after a certificate container.");
                    }
                }
                Reject<ArgumentException>(() => CertificateUtilities.DecodePublicPem(
                    Encoding.ASCII.GetBytes(certificate + Pem("CERTIFICATE", pfx))),
                    "A PFX concealed inside public certificate armor must be rejected before import.");
            }

            // Cross-certificate pairs preserve direction and reject malformed lengths, members and trailing data.
            var forward = fixtures["ca"];
            var reverse = fixtures["sample"];
            var pair = PublishedDirectory.DecodePair(PublishedDirectory.EncodePair(forward, reverse));
            Assert(pair[0].SequenceEqual(forward) && pair[1].SequenceEqual(reverse), "Pair directions changed.");
            pair = PublishedDirectory.DecodePair(PublishedDirectory.EncodePair(null, reverse));
            Assert(pair[0] == null && pair[1].SequenceEqual(reverse), "A reverse-only certificate pair was lost.");
            foreach (var malformed in new byte[][]
            {
                [0x30, 0],                         // Empty pair
                [0x30, 2, 0xa0, 0],                // Empty forward member
                [0x30, 0x81, 3, 0xa0, 1, 1],       // Long form for a short length
                [0x30, 5, 0xa0, 0x82, 0, 1, 1],    // Leading zero in the member length
                [0x30, 3, 0xa0, 2, 1],             // Truncated member
                [0x30, 3, 0xa0, 1, 1, 0],          // Trailing byte
                [0x30, 6, 0xa1, 1, 1, 0xa0, 1, 1], // Reverse member before forward
                [0x30, 6, 0xa0, 1, 1, 0xa0, 1, 1]  // Duplicate forward member
            })
                Reject<ArgumentException>(() => PublishedDirectory.DecodePair(malformed),
                    "A malformed pair was accepted.");

            // File validation and comparison must read identical artifacts across supported text encodings.
            var artifactPath = Path.Combine(output, "artifact.pem");
            using (var rsa = RSA.Create())
            {
                rsa.KeySize = 2048;
                var request = new CertificateRequest("CN=encoding.example.com", rsa,
                    HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSigningRequest();
                foreach (var artifact in new[] { (Label: "CERTIFICATE", Bytes: fixtures["ca"]),
                    (Label: "X509 CRL", Bytes: fixtures["base"]), (Label: "CERTIFICATE REQUEST", Bytes: request),
                    (Label: "NEW CERTIFICATE REQUEST", Bytes: request) })
                {
                    var pem = Pem(artifact.Label, artifact.Bytes);
                    var encodings = new List<byte[]> { artifact.Bytes,
                        Encoding.ASCII.GetBytes(Convert.ToBase64String(artifact.Bytes)), Encoding.ASCII.GetBytes(pem) };
                    foreach (var encoding in new[] { new UTF8Encoding(true), Encoding.Unicode, Encoding.BigEndianUnicode })
                        encodings.Add(encoding.GetPreamble().Concat(encoding.GetBytes(pem)).ToArray());
                    var expected = ComparisonData.Read(artifact.Bytes, artifactPath, CancellationToken.None);
                    foreach (var bytes in encodings)
                    {
                        File.WriteAllBytes(artifactPath, bytes);
                        var actual = ComparisonSource.File(artifactPath).Read(CancellationToken.None);
                        Assert(actual.Kind == expected.Kind &&
                            !ComparisonDocument.Compare(expected, actual).Any(row => row.Different),
                            "Text encoding changed the artifact's comparison properties.");
                        if (artifact.Label == "CERTIFICATE")
                            Assert(CertificateValidation.ReadCertificate(artifactPath).SequenceEqual(fixtures["ca"]),
                                "Certificate validation rejected a supported file encoding.");
                        else if (artifact.Label == "X509 CRL")
                            PublishedDirectory.ValidateArtifact(PublishedDirectory.Stores.Single(store =>
                                store.Id == "BaseCRL"), CertificateUtilities.DecodeObject(bytes, "X509 CRL", "CRL"),
                                OidNames.Windows);
                        else
                            Assert(CertificateUtilities.DecodeObject(bytes, "CERTIFICATE REQUEST",
                                "NEW CERTIFICATE REQUEST").SequenceEqual(request), "Request decoding changed the CSR.");
                    }
                }
            }
            foreach (var malformed in new[] { certificate + certificate, certificate + "trailing data",
                Pem("X509 CRL", fixtures["ca"]), Pem("CERTIFICATE REQUEST", fixtures["ca"]),
                certificate.Replace("END CERTIFICATE", "END X509 CRL"), "-----BEGIN CERTIFICATE-----\r\nAA==" })
            {
                File.WriteAllText(artifactPath, malformed, Encoding.Unicode);
                Reject<ArgumentException>(() => CertificateValidation.ReadCertificate(artifactPath),
                    "Single-certificate validation accepted malformed or mislabeled PEM.");
                Reject<ArgumentException>(() => ComparisonSource.File(artifactPath).Read(CancellationToken.None),
                    "Comparison silently ignored malformed PEM contents.");
            }
            File.WriteAllText(artifactPath, Pem("X509 CRL", fixtures["ca"]));
            Reject<ArgumentException>(() => CertificateValidation.Validate(fixtures["sample"], [artifactPath], [],
                true, false, false, 15, default, null), "A certificate labeled as a CRL was accepted as an issuer.");
            Reject<ArgumentException>(() => CertificateUtilities.DecodeObject(Encoding.ASCII.GetBytes(certificate),
                "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"), "Request submission accepted certificate armor.");
            Reject<ArgumentException>(() => CertificateUtilities.DecodeObject(bundle, "X509 CRL", "CRL"),
                "CRL publication accepted a certificate bundle.");
            Reject<InvalidDataException>(() => ComparisonData.Read(fixtures["ca"].Concat(new byte[] { 0 }).ToArray(),
                artifactPath, CancellationToken.None), "Comparison silently ignored trailing DER data.");

            // Single-certificate validation must not silently inspect only the first object in a DER file.
            foreach (var suffix in new[] { new byte[] { 0 }, fixtures["sample"] })
            {
                var joined = fixtures["ca"].Concat(suffix).ToArray();
                File.WriteAllBytes(artifactPath, joined);
                foreach (var input in new[] { joined, Encoding.ASCII.GetBytes(Pem("CERTIFICATE", joined)),
                    Encoding.ASCII.GetBytes(certificate + Pem("CERTIFICATE", joined)) })
                    Reject<ArgumentException>(() => BundleCount(input),
                        "Certificate Manager silently dropped extra data within a certificate.");
                Reject<ArgumentException>(() => CertificateValidation.ReadCertificate(artifactPath),
                    "Certificate validation silently ignored trailing DER data or another certificate.");
            }

            // A sharing violation during publication must preserve the destination and remove temporary output.
            var path = Path.Combine(output, "export.csv");
            var original = Encoding.UTF8.GetBytes("Existing export");
            File.WriteAllBytes(path, original);
            using (File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                Reject<IOException>(() => CertificateUtilities.WriteAtomic(path, fixtures["ca"], overwrite: true),
                    "Replacement of a locked destination unexpectedly succeeded.");
            Assert(File.ReadAllBytes(path).SequenceEqual(original) && Directory.GetFiles(output, "*.tmp").Length == 0,
                "A failed atomic write damaged the destination or left temporary files.");

            // Failed and cancelled streaming exports must not publish partial rows.
            var rows = Enumerable.Range(1, 1500).Select(id => new CertificateRow
            {
                Configuration = targets[0], RequestId = id, Disposition = 20,
                CommonName = id == 1 ? "=SUM(1,2)" : "service\"" + id + ",example", Requester = "test"
            }).ToArray();
            const int partialRead = 500, noFailure = -1;
            var source = new FixtureStore(targets[0], rows) { FailAfter = partialRead };
            var query = new QuerySpec { PageSize = 17 };
            var columns = new[] { "RequestID", "CommonName" };
            Reject<IOException>(() => source.Export(query, path, CancellationToken.None, null, columns,
                overwrite: true),
                "A failed CA scan was published as a successful export.");
            Assert(File.ReadAllBytes(path).SequenceEqual(original), "A failed export replaced the destination.");
            source.FailAfter = noFailure;
            using (var cancellation = new CancellationTokenSource())
            {
                source.AfterRow = count => { if (count == 600) cancellation.Cancel(); };
                Reject<OperationCanceledException>(() => source.Export(query, path, cancellation.Token, null,
                    columns, overwrite: true),
                    "A cancelled export was published.");
                Assert(File.ReadAllBytes(path).SequenceEqual(original), "Cancellation replaced the previous export.");
            }
            source.AfterRow = null;
            Assert(source.Export(query, path, CancellationToken.None, null, columns, overwrite: true) == rows.Length,
                "Export incorrectly stopped at the browser page size.");
            var csv = File.ReadAllText(path);
            Assert(csv.Contains("\"'=SUM(1,2)\"") && csv.Contains("\"service\"\"2,example\""),
                "CSV export did not escape formulas, quotes and commas.");
            var completed = File.ReadAllBytes(path);
            Reject<IOException>(() => source.Export(query, path, CancellationToken.None, null, columns,
                overwrite: false), "An export overwrote a file without overwrite permission.");
            Assert(File.ReadAllBytes(path).SequenceEqual(completed) && Directory.GetFiles(output, "*.tmp").Length == 0,
                "Export cleanup or overwrite protection failed.");

            // Long, valid export names must leave room for a temporary file in the same directory.
            var longPath = Path.Combine(output, new string('x', Math.Max(1, 235 - output.Length)) + ".csv");
            File.WriteAllBytes(longPath, original);
            source.Export(query, longPath, CancellationToken.None, null, columns, overwrite: true);
            Assert(File.ReadAllBytes(longPath).SequenceEqual(completed), "Long CSV filename changed the export.");
            CertificateUtilities.WriteAtomic(longPath, original, overwrite: true);
            Assert(File.ReadAllBytes(longPath).SequenceEqual(original), "Long filename prevented atomic replacement.");

            // A producer that fails after emitting rows must abort the merged result and unblock its peers.
            source.FailAfter = partialRead;
            var merged = new AllCertificateStore(new[] { source, new FixtureStore(targets[1], rows) });
            Reject<InvalidOperationException>(() => merged.Export(query, path, CancellationToken.None, null,
                columns, overwrite: true),
                "A partial multi-CA export was accepted as complete.");
            Assert(File.ReadAllBytes(path).SequenceEqual(completed),
                "A partial multi-CA export replaced the destination.");
            foreach (var ordered in new[] { false, true })
            {
                merged = new AllCertificateStore(new[] { source, new FixtureStore(targets[1], rows) });
                Reject<InvalidOperationException>(() =>
                    _ = merged.ReadRows(query, null, CancellationToken.None, ordered).ToArray(),
                    "A failed producer was not surfaced by the merged query.");
                source.FailAfter = noFailure;
                merged = new AllCertificateStore(new[] { source, new FixtureStore(targets[1], rows) });
                Assert(merged.ReadRows(query, null, CancellationToken.None, ordered).Take(1).Count() == 1,
                    "Ending a merged query early did not release its producers.");
                source.FailAfter = partialRead;
            }

            // Paging across equal IDs on different authorities must visit every record exactly once in both orders.
            foreach (var direction in new[] { ListSortDirection.Ascending, ListSortDirection.Descending })
            {
                var authorities = targets.Select(target => new FixtureStore(target,
                    new[] { 1, 2, 3, int.MaxValue }.Select(id => Row(target, id, "ok")).ToArray())).ToArray();
                var all = new AllCertificateStore(authorities);
                var seen = new List<CertificateRow>();
                CertificateRow cursor = null;
                for (var pageNumber = 0; ; pageNumber++)
                {
                    Assert(pageNumber < 20, "Multi-CA paging failed to advance.");
                    var page = all.ReadBrowserPage(new QuerySpec { PageSize = 2 }, cursor,
                        CancellationToken.None, direction);
                    seen.AddRange(page.Rows);
                    if (!page.HasMore) break;
                    cursor = page.Rows.Last();
                }
                var expected = CertificateStore.SortRows(authorities.SelectMany(authority => authority.Rows),
                    nameof(CertificateRow.RequestId), direction, CancellationToken.None);
                Assert(seen.Select(row => row.Configuration + ":" + row.RequestId).SequenceEqual(
                    expected.Select(row => row.Configuration + ":" + row.RequestId)),
                    "Equal-ID multi-CA pagination skipped, repeated or reordered records.");
            }

            // Competing workspace instances must reject stale saves and preserve the current valid settings.
            path = Path.Combine(output, "workspace.xml");
            File.Delete(path);
            var first = BrowserWorkspace.Load(path);
            first.Save(path);
            var stale = BrowserWorkspace.Load(path);
            first.UseUtc = true;
            first.Save(path);
            Reject<IOException>(() => stale.Save(path), "A stale workspace overwrote newer settings.");
            completed = File.ReadAllBytes(path);
            first.Current.Columns.Add(new BrowserColumn { Key = "CommonName", Width = double.NaN });
            Reject<InvalidDataException>(() => first.Save(path), "An invalid layout was saved.");
            Assert(File.ReadAllBytes(path).SequenceEqual(completed) && BrowserWorkspace.Load(path).UseUtc,
                "Workspace validation damaged the saved settings.");

            // Measure the real streaming writer on a large synthetic inventory without a native CA dependency.
            const int rowCount = 100_000;
            source = new FixtureStore(targets[0], Enumerable.Range(1, rowCount)
                .Select(id => new CertificateRow { RequestId = id, Disposition = 20, CommonName = "server-" + id })
                .ToArray());
            var watch = Stopwatch.StartNew();
            Assert(source.Export(query, Path.Combine(output, "large.csv"), CancellationToken.None, null, columns,
                overwrite: true) == rowCount, "The large export lost rows.");
            Console.WriteLine($"100,000-row CSV export: {watch.Elapsed.TotalMilliseconds:N0} ms.");
            Console.WriteLine("Encoded artifacts, PEM bundles, atomic output, CSV, cancellation, " +
                "multi-CA paging and workspace checks passed.");
        }

        private static void ChooseOutput(MainWindow window, string path, int format, bool accept = true)
        {
            // Drive the save picker through its real file check and replacement prompt.
            var picker = (FilePicker)window.ActivePage;
            picker.FileName = path;
            picker.FilterIndex = format;
            picker.RaiseEvent(new RoutedEventArgs(FrameworkElement.LoadedEvent));
            WaitFor(() => ((DataGrid)Field(picker, "files")).ItemsSource != null);
            var selection = (Task)Call(picker, "Accept");
            WaitFor(() => selection.IsCompleted || window.ActivePage != picker);
            if (window.ActivePage?.Title == "Replace File")
                Click(window.ActivePage, accept ? "_Continue" : "_Cancel");
            Complete(selection);
            if (!accept) picker.Close();
            Assert(picker.FileName == path && picker.FilterIndex == format && window.ActivePage != picker,
                "The picker did not complete the requested selection.");
        }

        private static void CheckReleaseViews(MainWindow window, string output)
        {
            // Editing the inputs must discard the time-aware report even after switching display zones.
            var validation = new ValidationWindow(fixtures["sample"], "Fixture", OidNames.Windows);
            ((CheckBox)Field(validation, "offline")).IsChecked = true;
            ((CheckBox)Field(validation, "retrieve")).IsChecked = false;
            Complete((Task)Call(validation, "Validate"));
            var report = (TextBox)Field(validation, "output");
            window.Dispatcher.Invoke(new Action(() => { }), DispatcherPriority.ContextIdle);
            Assert(report.Text.Length > 0 && ((Button)Field(validation, "saveReport")).Visibility == Visibility.Visible,
                "Offline validation produced no exportable report.");
            ((TextBox)Field(validation, "crlFiles")).Text = "other.crl";
            TimeDisplay.Current.UseUtc = !TimeDisplay.Current.UseUtc;
            window.Dispatcher.Invoke(new Action(() => { }), DispatcherPriority.ContextIdle);
            Assert(report.Text.Length == 0 &&
                ((Button)Field(validation, "saveReport")).Visibility == Visibility.Collapsed,
                "Changing the time zone restored a stale validation report or export action.");
            TimeDisplay.Current.UseUtc = !TimeDisplay.Current.UseUtc;

            var manager = new CertificateToolsWindow(names: OidNames.Windows);

            // A cancelled export preserves the destination and an accepted export honors the selected format.
            var exportPath = Path.Combine(output, "selected.pem");
            File.WriteAllText(exportPath, "Existing content");
            foreach (var accept in new[] { false, true })
            {
                var export = Dialogs.ExportCertificate(window, fixtures["ca"], "certificate.cer");
                ChooseOutput(window, exportPath, 2, accept);
                Complete(export);
                Assert(accept ? File.ReadAllText(exportPath).StartsWith("-----BEGIN CERTIFICATE-----") &&
                    CertificateValidation.ReadCertificate(exportPath).SequenceEqual(fixtures["ca"]) :
                    File.ReadAllText(exportPath) == "Existing content", "The certificate export ignored the picker.");
            }

            // Opening a bundle stays read-only; importing the same file must stop at the review page.
            var bundlePath = Path.Combine(output, "manager.p7b");
            var bundle = new X509Certificate2Collection();
            using (var first = new X509Certificate2(fixtures["ca"]))
            using (var second = new X509Certificate2(fixtures["sample"]))
            {
                bundle.Add(first);
                bundle.Add(second);
                File.WriteAllBytes(bundlePath, bundle.Export(X509ContentType.Pkcs7));
            }
            window.ShowPage(manager);
            CheckPfxExport(window, manager, output);
            var pfx = (CertificateFile)Field(manager, "loadedFile");
            var keyRow = pfx.Rows.First(row => row.HasPrivateKey);
            foreach (var import in new[] { false, true })
            {
                var previous = Field(manager, "rows");
                var operation = (Task)Call(manager, "OpenFile", import);
                var selected = (FilePicker)window.ActivePage;
                selected.FileName = bundlePath;
                selected.DialogResult = true;
                if (import) Complete(CancelImport());
                Complete(operation);
                Assert(Field(manager, "loadedStore") == null &&
                    ((List<InventoryCertificate>)Field(manager, "rows")).Count == 2,
                    "Opening a bundle did not produce a read-only inventory of both certificates.");
                if (import) Assert(ReferenceEquals(previous, Field(manager, "rows")),
                    "Cancelling import changed the displayed inventory.");
                else Assert(pfx.KeyCertificate(keyRow) == null, "Opening another file retained the previous PFX key.");

                async Task CancelImport()
                {
                    while (window.ActivePage.Title != "Review Certificate Import")
                    {
                        Assert(!operation.IsCompleted, "Import bypassed its review page.");
                        await Task.Delay(10);
                    }
                    var review = window.ActivePage;
                    Assert(Children(review).OfType<TextBlock>().Any(text =>
                        text.Text.Contains("Import all 2 certificate(s)")), "Import review omitted bundle members.");
                    Assert(Children(review).OfType<CheckBox>().All(box => !box.IsEnabled),
                        "A public certificate bundle incorrectly offered private-key exportability.");
                    review.DialogResult = false;
                }
            }
            window.ClosePage(manager, null);

            // Changing the CA or request must hide the previous issued certificate and report.
            ((TabControl)Field(manager, "tabs")).SelectedIndex = 2;
            var response = (TextBox)Field(manager, "enrollmentOutput");
            foreach (var field in new[] { "configuration", "requestId", "requestPath", "template" })
            {
                SetField(manager, "enrollmentResult", new EnrollmentResult { Certificate = fixtures["ca"] });
                response.Text = "Request 1 issued";
                var input = (TextBox)Field(manager, field);
                input.Text = "2";
                Assert(Field(manager, "enrollmentResult") == null && response.Text.Length == 0,
                    "A changed " + field + " retained the previous enrollment result.");
                input.Clear();
            }

            // Fail CSR validation with an empty subject and check that the previous certificate is cleared.
            SetField(manager, "enrollmentResult", new EnrollmentResult { Certificate = fixtures["ca"] });
            ((TextBox)Field(manager, "subject")).Clear();
            Complete((Task)Call(manager, "CreateCsr"));
            Assert(Field(manager, "enrollmentResult") == null &&
                ((TextBox)Field(manager, "enrollmentOutput")).Text.Contains("Operation failed"),
                "A failed new enrollment must not leave the previous issued certificate available for export.");
            ((TextBox)Field(manager, "subject")).Text = "CN=server.example.com";
            ((TextBox)Field(manager, "enrollmentOutput")).Clear();
            ((TextBlock)Field(manager, "status")).Text = "Ready.";
            ((TabControl)Field(manager, "tabs")).SelectedIndex = 0;

            // Editing the folder invalidates a selected file and any enumeration still in flight.
            var open = new FilePicker { FileName = bundlePath, Filter = "Certificate Bundle|*.p7b" };
            open.RaiseEvent(new RoutedEventArgs(FrameworkElement.LoadedEvent));
            var files = (DataGrid)Field(open, "files");
            var folder = (TextBox)Field(open, "folder");
            WaitFor(() => files.ItemsSource != null);
            files.SelectedItem = files.Items.Cast<object>().Single(item =>
                (string)item.GetType().GetProperty("Path").GetValue(item) == bundlePath);
            folder.Text = Path.GetDirectoryName(output);
            Assert(files.Items.Count == 0 && ((TextBox)Field(open, "names")).Text.Length == 0,
                "Editing the folder retained the previous file selection.");
            var read = (Task)Call(open, "ReadFolder", output);
            folder.Text = Path.GetDirectoryName(output);
            Complete(read);
            Assert(files.Items.Count == 0, "A stale folder read replaced the edited path's file list.");

            // Supply a save format and destination without triggering the initial folder scan.
            var picker = new FilePicker(save: true) { FileName = "certificate.cer" };
            SetField(picker, "patterns", new[] { "*.cer" });
            var formats = (ComboBox)Field(picker, "formats");
            formats.ItemsSource = new[] { "Certificate" };
            formats.SelectedIndex = 0;
            SetField(picker, "initialized", true);
            ((TextBox)Field(picker, "folder")).Text = output;

            // File checks must lock the selection and restore interaction after either acceptance or failure.
            var disabled = false;
            picker.IsEnabledChanged += (sender, args) => { if (!(bool)args.NewValue) disabled = true; };
            var selectedName = "selection-" + Guid.NewGuid().ToString("N") + ".cer";
            ((TextBox)Field(picker, "names")).Text = selectedName;
            window.ShowPage(picker);
            Complete((Task)Call(picker, "Accept"));
            Assert(disabled && picker.IsEnabled && picker.FileName == Path.Combine(output, selectedName) &&
                window.ActivePage != picker,
                "File selection remained editable during acceptance or failed to complete.");
            window.ShowPage(picker);
            ((TextBox)Field(picker, "names")).Text = Path.Combine(selectedName, "missing.cer");
            Complete((Task)Call(picker, "Accept"));
            Assert(picker.IsEnabled && window.ActivePage == picker && picker.FileNames.Length == 1 &&
                picker.FileName == Path.Combine(output, selectedName) &&
                ((TextBlock)Field(picker, "status")).Text.Contains("destination folder does not exist"),
                "A failed file check changed the accepted selection or left the picker disabled.");
            window.ClosePage(picker, null);
            ((TextBlock)Field(picker, "status")).Text = "";
            ((TextBox)Field(picker, "names")).Text = "certificate.cer";

            // Render the local workspaces without showing a window or contacting external services.
            // A cross-certificate pair has one directory value but two independently searchable certificates.
            var published = new PublishedPage();
            var cross = PublishedDirectory.Describe(PublishedDirectory.Stores.Single(store => store.Id == "CrossCA"),
                new PublishedObject { Name = "Test", DistinguishedName = "CN=Test" },
                PublishedDirectory.EncodePair(fixtures["ca"], fixtures["sample"]), OidNames.Windows);
            var snapshot = (PublishedSnapshot)Field(published, "snapshot");
            snapshot.Artifacts.AddRange(cross);
            var find = (TextBox)Field(published, "search");
            foreach (var member in cross)
            {
                find.Text = member.Certificate.Sha256.ToLowerInvariant();
                Assert(((DataGrid)Field(published, "grid")).Items.Cast<PublishedArtifact>().Single() == member,
                    "SHA-256 search did not identify the correct cross-certificate.");
            }
            snapshot.Artifacts.Clear();
            find.Clear();
            // Time-zone changes can remove results from both the comparison and its CSV export.
            var comparison = new ComparisonPage();
            var basis = ComparisonSource.Encoded(fixtures["ca"], "Test");
            Complete(comparison.Load(0, basis));
            Complete(comparison.Load(1, basis));
            ((CheckBox)Field(comparison, "differences")).IsChecked = false;
            var previousUtc = TimeDisplay.Current.UseUtc;
            TimeDisplay.Current.UseUtc = true;
            ((TextBox)Field(comparison, "search")).Text = " UTC";
            var compared = (DataGrid)Field(comparison, "grid");
            Assert(compared.Items.Count > 0, "Comparison omitted UTC date matches.");
            window.ShowPage(comparison);
            Render(window, Path.Combine(output, "comparison-results.png"), 1);
            var exporting = (Task)Call(comparison, "Export");
            TimeDisplay.Current.UseUtc = false;
            comparison.RefreshTimes(true);
            var csvPath = Path.Combine(output, Guid.NewGuid() + ".csv");
            ChooseOutput(window, csvPath, 1);
            Complete(exporting);
            Assert(!File.Exists(csvPath), "The file picker exported rows excluded by a time-zone change.");
            window.ClosePage(comparison, null);
            Assert(compared.Items.Count == 0 && !((Button)Field(comparison, "export")).IsEnabled,
                "Comparison retained UTC matches after switching to local time.");
            TimeDisplay.Current.UseUtc = previousUtc;

            var policies = new OidManagerPage();
            var store = new CertificateStore(targets[0]);
            var pages = new (string Name, WorkspacePage Page)[]
            {
                ("file-picker", picker), ("manager", manager), ("validation", new ValidationWindow()),
                ("details", new DetailsWindow(fixtures["ca"])), ("oid-manager", policies),
                ("published", published), ("comparison", new ComparisonPage()),
                ("administration", new AdministrationWindow(store, _ => { })),
                ("statistics", new StatisticsPage(store)), ("tools", new ToolWindow(store, _ => { }, () => { }))
            };
            foreach (var dark in new[] { false, true })
            {
                App.ApplyTheme(dark, false);
                var theme = dark ? "dark" : "light";
                foreach (var entry in pages)
                {
                    window.ShowPage(entry.Page);
                    Render(window, Path.Combine(output, entry.Name + "-" + theme + ".png"), 1);
                    Assert(!entry.Page.IsLoaded, "Preview rendering must not trigger live initialization.");
                    if (entry.Page is ComparisonPage)
                    {
                        // Both sets of source buttons must be visible before any results exist.
                        var header = (StackPanel)Field(entry.Page, "header");
                        var viewport = (ScrollViewer)LogicalTreeHelper.GetParent(header);
                        Assert(viewport.ScrollableHeight == 0 && Children(header).OfType<Button>()
                            .Count(button => button.ActualHeight > 0) == 6,
                            "Comparison source actions are missing or below the initial viewport.");
                    }
                    if (entry.Page == manager)
                    {
                        var tabs = (TabControl)Field(manager, "tabs");
                        for (var index = 1; index < tabs.Items.Count; index++)
                        {
                            tabs.SelectedIndex = index;
                            Render(window, Path.Combine(output, "manager-" + index + "-" + theme + ".png"), 1);
                        }
                        tabs.SelectedIndex = 0;
                    }
                    if (!dark)
                    {
                        if (entry.Page is StatisticsPage)
                            Render(window, Path.Combine(output, "statistics-wide.png"), 1, 1280, 800);
                        window.FontSize = 18;
                        Render(window, Path.Combine(output, entry.Name + "-text-150.png"), 1);
                        if (entry.Page == manager)
                        {
                            var location = (ComboBox)Field(manager, "location");
                            var label = new TextBlock { Text = (string)location.SelectedItem,
                                FontFamily = location.FontFamily, FontSize = location.FontSize };
                            label.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
                            Assert(location.ActualWidth + 1 >= label.DesiredSize.Width + 30,
                                "The selected store location is clipped with enlarged text.");

                            // Check the rendered timestamp against the full text at the active font size.
                            var inventory = (DataGrid)Field(manager, "inventory");
                            var expiry = inventory.Columns.Single(column => column.SortMemberPath == "NotAfter");
                            var timestamp = (TextBlock)expiry.GetCellContent(inventory.Items[0]);
                            var full = new TextBlock { Text = timestamp.Text, FontFamily = timestamp.FontFamily,
                                FontSize = timestamp.FontSize };
                            full.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
                            Assert(full.Text.Length == 16 && timestamp.ActualWidth + 1 >= full.DesiredSize.Width,
                                "The inventory clips the expiry time with enlarged text.");
                        }
                        window.FontSize = 12;
                    }
                    window.ClosePage(entry.Page, null);
                }
            }
            Console.WriteLine("Workspace previews rendered in both themes at minimum window dimensions.");

            // Enlarged text must fit the shared table rows without losing glyphs above or below the baseline.
            var table = new DataGrid { FontSize = 24, ItemsSource = new[] { new { Value = "Signing Key" } } };
            var column = new DataGridTextColumn
                { Header = "Certificate", Binding = new System.Windows.Data.Binding("Value") };
            table.Columns.Add(column);
            var tablePage = new WorkspacePage { Title = "Table Scaling", Content = table };
            window.ShowPage(tablePage);
            Render(window, Path.Combine(output, "table-text-200.png"), 1);
            var row = (DataGridRow)table.ItemContainerGenerator.ContainerFromIndex(0);
            var cell = column.GetCellContent(row);
            cell.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
            Assert(row.ActualHeight >= cell.DesiredSize.Height, "Enlarged table text is vertically clipped.");
            window.ClosePage(tablePage, null);

            // Exercise the browser's real loading path with local fixtures and render a documentation preview.
            Call(window, "ReturnToBrowser");
            var configuration = @"pki01.example.com\Example Issuing CA";
            var hosts = new[] { "portal", "vpn", "api", "mail", "files", "dc01" };
            var browserRows = Enumerable.Range(1, 18).Select(id => new CertificateRow
            {
                Configuration = configuration, RequestId = 50000 + id, Disposition = 20,
                CommonName = hosts[(id - 1) % hosts.Length] + (id > 6 ? "-" + ((id - 1) / 6 + 1) : "") + ".example.com",
                Requester = @"EXAMPLE\" + (id % 6 == 0 ? "DC01$" : "svc-enrollment"),
                Template = id % 6 == 0 ? "Domain Controller" : "Web Server",
                NotBefore = DateTime.UtcNow.Date.AddDays(-id), NotAfter = DateTime.UtcNow.Date.AddDays(365 - id),
                SerialNumber = "120000" + id.ToString("X4")
            }).ToArray();
            var browser = new FixtureStore(configuration, browserRows);
            SetField(window, "store", browser);
            window.ConfigurationBox.Text = window.TargetText.Text = configuration;

            // A local exclusion cannot establish a connection to a CA that fails on its first read.
            browser.FailAfter = 0;
            var excluded = new QuerySpec { Field = "Configuration", Value = targets[0] };
            Complete((Task)Call(window, "LoadPage", excluded, null, 0, true));
            var failed = BrowserWorkspace.Load(BrowserWorkspace.DefaultPath);
            Assert(failed.Current.Configuration != configuration && !failed.Authorities.Contains(configuration),
                "The browser remembered an unreachable CA excluded by a filter.");

            // A successful refresh after a connection error must also populate the remembered authority list.
            browser.FailAfter = -1;
            Complete((Task)Call(window, "Refresh", false));
            Assert(BrowserWorkspace.Load(BrowserWorkspace.DefaultPath).Authorities.Contains(configuration),
                "A successful retry was omitted from the remembered authorities.");
            Assert(window.Certificates.Items.Count == browserRows.Length && window.ExportButton.IsEnabled &&
                window.ResultsLoading.Visibility == Visibility.Collapsed,
                "The browser did not publish its completed page or clear loading state.");
            // A second writer can create the destination after the picker accepts a new file.
            var concurrent = Path.Combine(output, Guid.NewGuid() + ".csv");
            browser.AfterRow = count => { if (count == 1) File.WriteAllText(concurrent, "Other writer"); };
            Call(window, "ExportClick", null, null);
            ChooseOutput(window, concurrent, 1);
            WaitFor(() => File.Exists(concurrent) && !(bool)Field(window, "busy"));
            Assert(File.ReadAllText(concurrent) == "Other writer" && Directory.GetFiles(output, "*.tmp").Length == 0,
                "The browser replaced an unconfirmed file or left temporary output.");
            File.Delete(concurrent);
            window.StatusText.Text = "Sample Data · 18 Issued Certificates · No Live CA Connection";
            window.SearchHint.Text = "Search And Sorting Cover All Matching Records";
            Render(window, Path.Combine(output, "browser-dark.png"), 1, 1280, 800);
            App.ApplyTheme(false, false);
            Render(window, Path.Combine(output, "browser-light.png"), 1, 1280, 800);
            window.FontSize = 18;
            Render(window, Path.Combine(output, "browser-text-150.png"), 1);
            window.FontSize = 12;

            // Retain the parent tool highlight and respect navigation vetoes when reopening the current view.
            window.ShowPage(new OidManagerPage());
            var child = new WorkspacePage();
            var blocked = true;
            child.Closing += (sender, e) => e.Cancel = blocked;
            window.ShowPage(child);
            void OpenCurrent() => ((ListBoxItem)window.Views.SelectedItem).RaiseEvent(
                new MouseButtonEventArgs(Mouse.PrimaryDevice, 0, MouseButton.Left)
                    { RoutedEvent = UIElement.PreviewMouseLeftButtonDownEvent });
            OpenCurrent();
            Assert(window.ActivePage == child && Selector.GetIsSelected(window.OidManagerButton),
                "Blocked navigation lost the current tool.");
            blocked = false;
            OpenCurrent();
            Assert(window.ActivePage == null && !Selector.GetIsSelected(window.OidManagerButton) &&
                window.Certificates.Items.Count == browserRows.Length, "Could not reopen the current browser view.");

            // Cancelling a field change must restore the entire applied filter at startup.
            window.SearchBox.Text = browserRows[0].CommonName;
            window.MatchMode.SelectedIndex = (int)SearchMatch.Exact;
            Complete((Task)Call(window, "LoadPage", Call(window, "ReadQuery"), null, 0, true));
            SetField(window, "filtersDirty", true);
            Call(window, "RestoreSearchFields", (object)new[] { "RequestID" });
            var timer = (DispatcherTimer)Field(window, "filterTimer");
            timer.Start();
            Call(window, "UpdateControls");
            Call(window, "CancelClick", null, null);
            Assert(!timer.IsEnabled && !window.CancelButton.IsEnabled && window.StatusText.Text == "Search cancelled.",
                "Cancelling a delayed search left the browser waiting for a CA call.");
            timer.Start();
            Call(window, "UpdateControls");
            Complete((Task)Call(window, "Refresh", false));
            Assert(!window.CancelButton.IsEnabled && window.SearchHint.Text.Contains("positive request ID"),
                "A rejected filter left a nonexistent search available for cancellation.");
            Call(window, "PersistWorkspace");
            var restored = (QuerySpec)Call(new MainWindow(), "ReadQuery");
            Assert(restored.Field == "CommonName" && restored.Value == browserRows[0].CommonName &&
                restored.Match == SearchMatch.Exact, "A cancelled field edit corrupted the saved search.");
        }
    }

    internal sealed class FixtureStore(string configuration, CertificateRow[] rows) : CertificateStore(configuration)
    {
        internal CertificateRow[] Rows => rows;
        internal int FailAfter = -1;
        internal Action<int> AfterRow;

        public override IEnumerable<CertificateRow> ReadRows(QuerySpec query, int? before,
            CancellationToken token, bool ordered = true, string[] fields = null, bool ascending = false)
        {
            var count = 0;
            var selected = rows.Where(row => !before.HasValue || (ascending ?
                row.RequestId > before : row.RequestId < before)).Where(query.Matches);
            if (ordered) selected = ascending ? selected.OrderBy(row => row.RequestId) :
                selected.OrderByDescending(row => row.RequestId);
            foreach (var row in selected)
            {
                token.ThrowIfCancellationRequested();
                if (count == FailAfter) throw new IOException("Simulated CA connection loss");
                yield return row;
                count++;
                AfterRow?.Invoke(count);
            }
        }
    }
}
