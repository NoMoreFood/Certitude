//
// Copyright (c) Bryan Berns.
// Licensed under GPLv3. See LICENSE.md.
//

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Threading;

namespace Certitude
{
    internal sealed class CertificateToolsWindow : WorkspacePage
    {
        private readonly Action<string> record;
        private readonly Lazy<OidNames> oidNames;
        private OidNames oids = OidNames.Windows;
        private readonly TabControl tabs = new TabControl();
        private readonly TextBlock status = new TextBlock { TextWrapping = TextWrapping.Wrap };
        private readonly Button cancel;
        private readonly ComboBox location = new ComboBox
            { ItemsSource = new[] { "Local Machine", "Current User" }, SelectedIndex = 0, MinWidth = 125 };
        private readonly ComboBox storeName = new ComboBox
            { ItemsSource = CertificateUtilities.StoreNames, SelectedIndex = 0, MinWidth = 125 };
        private readonly TextBox search = new TextBox { Width = 235 };
        private readonly ComboBox validity = new ComboBox { MinWidth = 145, SelectedIndex = 0,
            ItemsSource = new[] { "All Dates", "Expired", "Expires In 30 Days", "Expires In 90 Days", "Not Yet Valid" } };
        private readonly ComboBox keys = new ComboBox { MinWidth = 135, SelectedIndex = 0,
            ItemsSource = new[] { "Any Key Status", "Has Private Key", "No Private Key" } };
        private readonly DataGrid inventory = new DataGrid { SelectionMode = DataGridSelectionMode.Extended };
        private readonly WrapPanel inventoryActions = new WrapPanel();
        private readonly TextBox details = Dialogs.OutputBox(monospace: true);
        private readonly TextBlock source = new TextBlock { TextWrapping = TextWrapping.Wrap };
        private readonly TextBlock counts = new TextBlock
            { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 4) };
        private readonly DispatcherTimer searchTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(250) };
        private List<InventoryCertificate> rows = new List<InventoryCertificate>();
        private CertificateFile loadedFile;
        private StoreLocation loadedLocation;
        private string loadedStore;
        private CancellationTokenSource cancellation;
        private TlsProbeResult tlsResult;
        private TextBox tlsOutput;
        private TextBox endpoint;
        private TextBox port;
        private TextBox serverName;
        private TextBox expected;
        private TextBox timeout;
        private CheckBox checkRevocation, directTls;
        private TextBox chainUrl, chainFolder, fetchOutput;
        private CheckBox directFetch;
        private TextBox subject;
        private TextBox dns;
        private TextBox ips;
        private TextBox template;
        private TextBox configuration;
        private TextBox requestPath;
        private TextBox requestId;
        private TextBox enrollmentOutput;
        private ComboBox algorithm;
        private CheckBox machine;
        private CheckBox exportable;
        private CheckBox serverAuth;
        private CheckBox clientAuth;
        private EnrollmentResult enrollmentResult;

        public CertificateToolsWindow(string config = "", Action<string> log = null, OidNames names = null)
        {
            // Create the local certificate workspace with OID names from the selected CA or forest.
            oidNames = new Lazy<OidNames>(() => names ?? (config.Length == 0 ? OidNames.Local : OidNames.Load(config)));
            record = log ?? (text => { });
            Title = "Certificate Manager — " + Environment.MachineName;
            var layout = new DockPanel { Margin = new Thickness(8) };
            var footer = new DockPanel { Margin = new Thickness(0, 6, 0, 0) };
            DockPanel.SetDock(footer, Dock.Bottom);
            layout.Children.Add(footer);

            // Keep operation status and cancellation accessible beneath all tool tabs.
            cancel = new Button { Content = "_Cancel Operation", IsEnabled = false, Margin = new Thickness(12, 0, 0, 0) };
            cancel.SetResourceReference(StyleProperty, "HideWhenDisabled");
            Glyphs.SetIcon(cancel, Glyphs.Cancel);
            cancel.Click += (sender, e) => cancellation?.Cancel();
            DockPanel.SetDock(cancel, Dock.Right);
            footer.Children.Add(cancel);
            footer.Children.Add(status);
            layout.Children.Add(tabs);
            Content = layout;

            // Build the tools and connect debounced inventory filtering to source changes.
            BuildInventory();
            BuildTls();
            BuildEnrollment(config);
            BuildChainFetch();
            searchTimer.Tick += (sender, e) => { searchTimer.Stop(); ApplyFilters(); };
            search.TextChanged += (sender, e) => { searchTimer.Stop(); searchTimer.Start(); };
            validity.SelectionChanged += (sender, e) => ApplyFilters();
            keys.SelectionChanged += (sender, e) => ApplyFilters();
            location.SelectionChanged += (sender, e) => SourceChanged();
            storeName.SelectionChanged += (sender, e) => SourceChanged();
            Closed += () => SetFile(null);
            Closing += (sender, e) =>
            {
                // Cancel active work before allowing the certificate workspace to close.
                searchTimer.Stop();
                if (cancellation == null) return;
                cancellation.Cancel();
                e.Cancel = true;
                status.Text = "Waiting for the current Windows call to return. Close again when it finishes.";
            };

            // Explain the available tools and load the initial Windows store once.
            status.Text = "Open a store or file, check a TLS endpoint, create a request, or fetch a server chain.";
            OnFirstLoad(Reload);
        }

        private DockPanel Page(string title, FrameworkElement content)
        {
            // Create a tool tab with a consistent header area.
            var page = new DockPanel { Margin = new Thickness(6) };
            DockPanel.SetDock(content, Dock.Top);
            page.Children.Add(content);
            tabs.Items.Add(new TabItem { Header = Dialogs.Caption(title), Content = page });
            return page;
        }

        private static CheckBox Check(Panel panel, string caption, bool value = false)
        {
            // Add a consistently spaced, title-cased option to the form.
            var check = new CheckBox { Content = Dialogs.Caption(caption), IsChecked = value, Margin = new Thickness(0, 0, 12, 6) };
            panel.Children.Add(check);
            return check;
        }

        private async Task Run(string message, Func<CancellationToken, Task> operation, bool resolveNames = true)
        {
            // Serialize tool operations and expose a shared cancellation control.
            if (cancellation != null) return;
            using var cursor = BusyCursor.Enter();
            using var request = new CancellationTokenSource();
            cancellation = request;
            tabs.IsEnabled = false;
            cancel.IsEnabled = true;
            status.Text = message;
            UpdateContextMenu();
            try
            {
                // Refresh OID names before running the operation and append resolution status.
                if (resolveNames) oids = await Task.Run(() => oidNames.Value.Refresh(), request.Token);
                request.Token.ThrowIfCancellationRequested();
                await operation(request.Token);
                if (resolveNames) status.Text += " · " + oids.Status;
            }
            catch (OperationCanceledException)
            {
                status.Text = tabs.SelectedIndex == 3 ? "Fetch cancelled. Any saved files remain in the folder." :
                    "Cancelled. Completed key/store/CA changes remain applied; review before retrying.";
            }
            catch (Exception error)
            {
                // Display the complete failure in the active tool and a concise status message.
                var messageText = CaAdministration.Error(error);
                status.Text = messageText.Replace("\r", "").Split('\n')[0];
                var output = tabs.SelectedIndex switch
                    { 0 => details, 1 => tlsOutput, 2 => enrollmentOutput, _ => fetchOutput };
                if (tabs.SelectedIndex == 1) tlsResult = null;
                if (tabs.SelectedIndex == 2) enrollmentResult = null;
                output?.Text = "Operation failed\r\n\r\n" + messageText;
            }
            finally
            {
                // Restore tool interaction and report completion after the operation settles.
                record(status.Text);
                cancellation = null;
                tabs.IsEnabled = true;
                cancel.IsEnabled = false;
                UpdateContextMenu();
            }
        }

        private Task<bool> Confirm(string title, string text) => Dialogs.Confirm(this, title, text);

        private void BuildInventory()
        {
            // Provide Windows store selection alongside file inspection and import actions.
            var header = new StackPanel();
            var page = Page("_Windows stores / files", header);
            var choose = new WrapPanel();
            header.Children.Add(choose);
            Dialogs.StackedField(choose, "Store location", location);
            Dialogs.StackedField(choose, "Store (My = Personal)", storeName);
            Dialogs.Button(choose, "_Load store", async () => await Reload(), "PrimaryButton")
                .VerticalAlignment = VerticalAlignment.Bottom;
            Dialogs.Button(choose, "_Open file…", async () => await OpenFile())
                .VerticalAlignment = VerticalAlignment.Bottom;
            var import = Dialogs.Button(choose, "_Import file…", async () => await OpenFile(true));
            import.VerticalAlignment = VerticalAlignment.Bottom;
            header.Children.Add(source);

            // Place text, expiry, and private-key filters above the inventory actions.
            var filters = new WrapPanel { Margin = new Thickness(0, 6, 0, 9) };
            header.Children.Add(filters);
            Dialogs.StackedField(filters, "Search Certificates", search);
            search.ToolTip = "Search by subject, SAN, issuer, EKU or thumbprint.";
            Dialogs.StackedField(filters, "Expiry", validity);
            Dialogs.StackedField(filters, "Private key association", keys);

            // Expose certificate details, native viewing, validation, and export actions.
            var actions = inventoryActions;
            header.Children.Add(actions);
            Dialogs.Button(actions, "_View Details", ViewCertificate).Tag = "View";
            Dialogs.Button(actions, "_Windows Certificate Viewer", ViewInWindows).Tag = "Windows";
            Dialogs.Button(actions, "CRL / chain chec_k…", ValidateSelected).Tag = "Validate";
            Dialogs.Button(actions, "_Export…", async () => await Export()).Tag = "Export";
            Dialogs.Button(actions, "Export _CSV…", async () => await Run("Exporting inventory…", async token =>
            {
                // Export only the currently filtered inventory rows to CSV.
                var save = await FilePicker.ChooseSave(this, "certificate-inventory.csv", "CSV|*.csv");
                if (save != null)
                {
                    var visible = inventory.Items.Cast<InventoryCertificate>().ToArray();
                    await Task.Run(() => CertificateUtilities.ExportInventory(visible, save.FileName, save.Overwrite),
                        token);
                    status.Text = "Exported the filtered inventory.";
                }
            })).Tag = "CSV";

            // Add private-key and store-editing actions to the inventory toolbar.
            Dialogs.Button(actions, "Test private _key", async () => await PrivateKeyTest()).Tag = "Key";
            Dialogs.Button(actions, "Friendly _Name…", async () => await EditName()).Tag = "Name";
            Dialogs.Button(actions, "_Copy / Move…", async () => await Transfer()).Tag = "Transfer";
            Dialogs.Button(actions, "_Remove…", async () => await Remove()).Tag = "Remove";
            header.Children.Add(counts);

            // Split the inventory table from its resizable details preview.
            var body = new Grid();
            body.RowDefinitions.Add(new RowDefinition { Height = new GridLength(3, GridUnitType.Star) });
            body.RowDefinitions.Add(new RowDefinition { Height = new GridLength(6) });
            body.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            var splitter = new GridSplitter { Height = 6, HorizontalAlignment = HorizontalAlignment.Stretch };
            Grid.SetRow(splitter, 1);
            Grid.SetRow(details, 2);
            body.Children.Add(inventory);
            body.Children.Add(splitter);
            body.Children.Add(details);
            page.Children.Add(body);

            // Keep inventory rows and details accessible when a narrow view or larger text expands the controls.
            Dialogs.ScrollHeader(page, header, 150);

            // Define certificate metadata columns with appropriate widths and date formatting.
            foreach (var (label, property, width) in new[] { ("Subject", "Subject", 235),
                ("Friendly Name", "FriendlyName", 160), ("Expiry (UTC)", "NotAfter", 0),
                ("Days left", "DaysLeft", 0), ("Private key", "HasPrivateKey", 0), ("Issuer", "Issuer", 250),
                ("SAN", "AlternativeNames", 260),
                ("EKU", "Purposes", 230), ("Algorithm", "Algorithm", 100), ("Key bits", "KeyBits", 0),
                ("Findings", "Findings", 220), ("Thumbprint", "Thumbprint", 330) })
            {
                var field = new DataGridTextColumn { Header = Dialogs.Caption(label),
                    Width = width == 0 ? DataGridLength.Auto : new DataGridLength(width),
                    SortMemberPath = property, Binding = property == "NotAfter" ?
                        TimeDisplay.Binding(property, "yyyy-MM-dd HH:mm") : new Binding(property) };
                if (property == "NotAfter") TimeDisplay.Label(field, DataGridColumn.HeaderProperty, label);
                inventory.Columns.Add(field);
            }

            // Keep the details preview synchronized with the current inventory selection.
            inventory.SelectionChanged += (sender, e) =>
            {
                TimeDisplay.Text(details, () => inventory.SelectedItem is
                    InventoryCertificate item ? CertificateUtilities.Details(item).ToString() : "");
                UpdateContextMenu();
            };
            inventory.MouseDoubleClick += (sender, e) =>
            {
                // Open the native viewer only for a double-click on one selected certificate row.
                if (cancellation != null || inventory.SelectedItems.Count != 1 ||
                    !Dialogs.IsRowClick(inventory, e)) return;
                e.Handled = true;
                ViewInWindows();
            };

            // Attach sorting feedback and certificate actions to the inventory and details preview.
            BusyCursor.OnSorting(inventory);
            Dialogs.CertificateMenu(details, () => (inventory.SelectedItem as InventoryCertificate)?.Encoded,
                ViewInWindows, () => cancellation == null && inventory.SelectedItems.Count == 1);
            BuildContextMenu();
            UpdateContextMenu();
        }

        private void BuildContextMenu()
        {
            // Group certificate inspection and export actions in the row menu.
            var menu = Dialogs.RowMenu(inventory);
            Dialogs.MenuItem(menu, "_View Details", Glyphs.Document, "View", ViewCertificate);
            Dialogs.MenuItem(menu, "Open In _Windows Certificate Viewer", Glyphs.Certificate, "Windows", ViewInWindows);
            Dialogs.MenuItem(menu, "Certificate / CRL Chec_k", Glyphs.Check, "Validate", ValidateSelected);
            Dialogs.MenuItem(menu, "_Export…", Glyphs.Save, "Export", async () => await Export());

            // Expose copy commands for the selected certificate identities.
            menu.Items.Add(new Separator());
            Dialogs.MenuItem(menu, "Copy _Thumbprints", Glyphs.Copy, "Copy thumbprints", () => Dialogs.CopyText(
                string.Join(Environment.NewLine, inventory.SelectedItems.Cast<InventoryCertificate>()
                    .Select(row => row.Thumbprint))));
            Dialogs.MenuItem(menu, "Copy _Subjects", Glyphs.Copy, "Copy subjects", () => Dialogs.CopyText(
                string.Join(Environment.NewLine, inventory.SelectedItems.Cast<InventoryCertificate>()
                    .Select(row => row.Subject))));

            // Group store mutations and private-key checks separately from general actions.
            menu.Items.Add(new Separator());
            Dialogs.MenuItem(menu, "Test Private Ke_y", Glyphs.Key, "Key", async () => await PrivateKeyTest());
            Dialogs.MenuItem(menu, "Friendly _Name…", Glyphs.Edit, "Name", async () => await EditName());
            Dialogs.MenuItem(menu, "_Copy / Move…", Glyphs.Copy, "Transfer", async () => await Transfer());
            Dialogs.MenuItem(menu, "_Remove From Store…", Glyphs.Delete, "Remove", async () => await Remove());
            menu.Items.Add(new Separator());
            Dialogs.MenuItem(menu, "Select _All", Glyphs.SelectAll, "Select all", inventory.SelectAll, "Ctrl+A");
            Dialogs.MenuItem(menu, "Re_load Store", Glyphs.Refresh, "Reload", async () => await Reload());
            menu.Opened += (sender, e) => UpdateContextMenu();
            Dialogs.ComparisonMenu(inventory, () => ComparisonSource.Encoded(
                ((InventoryCertificate)inventory.SelectedItem).Encoded, ((InventoryCertificate)inventory.SelectedItem).Subject),
                () => inventory.SelectedItems.Count == 1, () => cancellation == null && inventory.IsEnabled);
        }

        private void UpdateContextMenu()
        {
            // Keep toolbar and row-menu actions consistent with the current selection and loaded source.
            var selected = inventory.SelectedItems.Cast<InventoryCertificate>().ToArray();
            var ready = cancellation == null && inventory.IsEnabled;
            var any = ready && selected.Length > 0;
            var stored = any && loadedStore != null;
            foreach (var item in inventory.ContextMenu.Items.OfType<MenuItem>().Cast<FrameworkElement>()
                .Concat(inventoryActions.Children.OfType<Button>()))
            {
                // Require an appropriate selection and Windows store for each operation.
                bool? enabled = (string)item.Tag switch
                {
                    "View" or "Windows" or "Validate" => ready && selected.Length == 1,
                    "Export" or "Copy thumbprints" or "Copy subjects" => any,
                    "Key" => stored && selected.Length == 1 && selected[0].HasPrivateKey,
                    "Name" => stored && selected.Length == 1,
                    "Transfer" or "Remove" => stored,
                    "Select all" or "CSV" => ready && inventory.Items.Count > 0,
                    "Reload" => ready && loadedStore != null,
                    _ => null
                };
                if (enabled.HasValue) item.IsEnabled = enabled.Value;
            }
            // Hide store-only actions when browsing a file or filtering out private keys.
            bool Applicable(FrameworkElement item) => (string)item.Tag switch
            {
                "Key" => loadedStore != null && keys.SelectedIndex != 2,
                "Name" or "Transfer" or "Remove" or "Reload" => loadedStore != null,
                _ => true
            };
            foreach (var button in inventoryActions.Children.OfType<Button>())
                button.Visibility = Applicable(button) ? Visibility.Visible : Visibility.Collapsed;
            Dialogs.FilterMenu(inventory.ContextMenu, Applicable);
        }

        private StoreLocation Location =>
            location.SelectedIndex == 0 ? StoreLocation.LocalMachine : StoreLocation.CurrentUser;

        private void SetFile(CertificateFile file)
        {
            // Release the previous file's ephemeral keys when its inventory is replaced or closed.
            loadedFile?.Dispose();
            loadedFile = file;
        }

        private async void SourceChanged()
        {
            // Clear the inventory immediately when the selected store or location changes.
            SetFile(null);
            rows.Clear();
            loadedStore = null;
            source.Text = "";
            ApplyFilters();

            // Read the selected store automatically once the certificate workspace is visible.
            if (IsLoaded) await Reload();
        }

        private async Task Reload()
        {
            // Capture the requested Windows store and invalidate cached directory names.
            if (cancellation != null) return;
            OidNames.Invalidate();
            var target = Location;
            var name = (string)storeName.SelectedItem;
            await Run("Reading " + target + "\\" + name + "…", async token =>
            {
                // Replace inventory rows only after the complete store lookup finishes.
                rows = await Task.Run(() => CertificateUtilities.ReadStore(target, name, token, oids), token);
                SetFile(null);
                loadedLocation = target;
                loadedStore = name;
                source.Text = Environment.MachineName + " · " + target + "\\" + name;
                ApplyFilters();
                status.Text = $"Loaded {rows.Count:N0} certificates. " +
                    "Private key access and trust have not been tested.";
            });
        }

        private void ApplyFilters()
        {
            // Apply all inventory filters against a common current time and update the counts.
            var now = DateTime.UtcNow;
            var filtered = rows.Where(row => row.Matches(search.Text,
                validity.SelectedIndex, keys.SelectedIndex, now)).ToList();
            inventory.ItemsSource = filtered;
            counts.Text = $"{filtered.Count:N0} shown / {rows.Count:N0} loaded · " +
                $"{rows.Count(row => row.NotAfter <= now):N0} expired · " +
                $"{rows.Count(row => row.NotAfter > now && row.NotAfter <= now.AddDays(30)):N0} expire within 30 days";
            UpdateContextMenu();
        }

        internal static Task<byte[]> ReadInput(string path, CancellationToken token) =>
            Task.Run(() => CertificateUtilities.ReadBytes(path, token: token), token);

        private async Task OpenFile(bool import = false)
        {
            // Capture the destination before inspecting the selected bundle in memory.
            var open = new FilePicker { Filter = "Certificates / chains / PFX|" +
                "*.cer;*.crt;*.pem;*.p7b;*.p7c;*.pfx;*.p12" + (import ? "" : "|All files|*.*") };
            if (await open.ShowAsync() != true) return;
            var target = Location;
            var name = (string)storeName.SelectedItem;
            var imported = false;
            byte[] input = null;
            var operation = Run(import ? "Reading import file…" : "Opening certificate file…", async token =>
            {
                // Decode the bundle in memory before any certificates or keys are installed.
                input = await ReadInput(open.FileName, token);
                var pfx = await Task.Run(() =>
                {
                    var decoded = CertificateUtilities.DecodePublicPem(input);
                    if (!ReferenceEquals(decoded, input)) Array.Clear(input, 0, input.Length);
                    input = decoded;
                    return X509Certificate2.GetCertContentType(input) == X509ContentType.Pkcs12;
                }, token);
                var password = "";
                token.ThrowIfCancellationRequested();
                if (pfx)
                {
                    password = await Password(import ? "Import PFX" : "Open PFX", false);
                    if (password == null) return;
                }
                var file = await Task.Run(() => new CertificateFile(input, password, token, oids,
                    pfx && !import ? open.FileName : null), token);
                var preview = file.Rows;

                // Show decoded file contents as a read-only inventory with no store association.
                if (!import)
                {
                    SetFile(file);
                    rows = preview;
                    loadedStore = null;
                    source.Text = "File: " + open.FileName + " · read only";
                    ApplyFilters();
                    status.Text = pfx && preview.Any(row => row.HasPrivateKey) ?
                        "PFX opened in memory. Select a certificate with a private key and choose Export." :
                        "File opened for inspection.";
                    return;
                }
                file.Dispose();

                // Explain the exact destination and trust impact in the import review page.
                var dialog = new WorkspacePage { Owner = this, Title = "Review Certificate Import" };
                var panel = new DockPanel { Margin = new Thickness(8) };
                var top = new StackPanel();
                DockPanel.SetDock(top, Dock.Top);
                panel.Children.Add(top);
                Dialogs.Note(top, $"Import all {preview.Count} certificate(s) into " +
                    $"{Environment.MachineName} · {target}\\{name}. Root/TrustedPeople imports change trust. " +
                    "All certificates in a bundle go into this selected store; " +
                    "the chain is not distributed among stores. Service bindings are unchanged.");

                // Offer private-key exportability only for PFX imports.
                var allowExport = Check(top, "Allow later private-key export (PFX only)");
                allowExport.IsEnabled = pfx;
                var buttons = new WrapPanel { Margin = new Thickness(0, 6, 0, 0) };
                DockPanel.SetDock(buttons, Dock.Bottom);
                panel.Children.Add(buttons);
                Dialogs.Button(buttons, "_Import", () => dialog.DialogResult = true);
                Dialogs.Button(buttons, "_Cancel", () => dialog.DialogResult = false);

                // List every certificate and key association before accepting the import.
                var list = Dialogs.OutputBox(monospace: true);
                list.Text = string.Join("\r\n\r\n", preview.Select(row => row.Subject + "\r\n" + row.Thumbprint +
                    "\r\nPrivate key: " + row.HasPrivateKey + "; CA: " + row.IsCa));
                panel.Children.Add(list);
                dialog.Content = panel;
                if (await dialog.ShowAsync() != true) return;

                // Import the reviewed bundle with the chosen key policy and show per-certificate results.
                var canExport = allowExport.IsChecked == true;
                var report = await Task.Run(() =>
                    CertificateUtilities.Import(input, password, target, name, canExport, token));
                imported = true;
                record(report);
                Dialogs.Report(this, "Import results", report);
                status.Text = "Import finished. Review individual results for failures or cancellation.";
            });

            // A PFX can contain unencrypted key bags even when its integrity is password-protected.
            try { await operation; }
            finally { if (input != null) Array.Clear(input, 0, input.Length); }
            if (imported) await Reload();
        }

        private InventoryCertificate Selected()
        {
            // Require an unambiguous single certificate for inspection actions.
            if (inventory.SelectedItems.Count != 1) throw new ArgumentException("Select one certificate.");
            return (InventoryCertificate)inventory.SelectedItem;
        }

        private async void ViewCertificate()
        {
            // Open decoded details for the selected inventory certificate.
            try
            {
                await Dialogs.Certificate(this, Selected().Encoded, oids);
            }
            catch (Exception error) { status.Text = CaAdministration.Error(error); }
        }

        private void ViewInWindows()
        {
            // Avoid opening the native viewer during another certificate operation.
            if (cancellation != null) return;
            try
            {
                // Use the live store certificate when available so the viewer sees its key association.
                var certificate = Selected();
                if (loadedStore == null) { Dialogs.WindowsCertificate(this, certificate.Encoded); return; }
                CertificateUtilities.WithCertificate(loadedLocation, loadedStore, certificate, false,
                    (store, value) => Dialogs.WindowsCertificate(this, value));
            }
            catch (Exception error) { status.Text = CaAdministration.Error(error); }
        }

        private void ValidateSelected()
        {
            // Open validation with the selected certificate and its source context.
            try { new ValidationWindow(Selected().Encoded, source.Text, oids) { Owner = this }.Show(); }
            catch (Exception error) { status.Text = CaAdministration.Error(error); }
        }

        private Task PrivateKeyTest() => Run("Testing private key access…", async token =>
        {
            // Require an installed key and confirm the signing challenge before testing access.
            var selected = Selected();
            if (loadedStore == null)
                throw new ArgumentException("Load a Windows store to test the installed private key.");
            if (!await Confirm("Test private key", "Sign and verify a random challenge using " + selected.Subject +
                "? A hardware key provider may request its PIN.")) return;
            details.Text = await Task.Run(() => CertificateUtilities.WithCertificate(loadedLocation, loadedStore,
                selected, false, (store, certificate) =>
                    CertificateUtilities.TestPrivateKey(certificate)), token);
            status.Text = details.Text;
        });

        private async Task EditName()
        {
            // Track whether a friendly-name change requires the inventory to reload.
            var changed = false;
            await Run("Editing certificate name…", async token =>
            {
                // Edit the selected store certificate friendly name without changing its signed contents.
                if (loadedStore == null) throw new ArgumentException("Load a Windows store first.");
                var selected = Selected();
                var name = await Dialogs.Prompt(this, "Edit Friendly Name", "Friendly Name", selected.FriendlyName);
                if (name == null) return;
                await Task.Run(() => CertificateUtilities.WithCertificate(loadedLocation, loadedStore,
                    selected, true, (store, certificate) => { certificate.FriendlyName = name; }), token);
                changed = true;
                status.Text = "Friendly name updated. The signed certificate is unchanged.";
            });
            if (changed) await Reload();
        }

        private async Task Transfer()
        {
            // Track completed transfers so the source inventory can be refreshed.
            var changed = false;
            await Run("Preparing certificate transfer…", async token =>
            {
                // Require selected store certificates and explain the copy or move consequences.
                if (loadedStore == null) throw new ArgumentException("Load a Windows store first.");
                var selected = inventory.SelectedItems.Cast<InventoryCertificate>().ToArray();
                if (selected.Length == 0) throw new ArgumentException("Select certificates to copy or move.");
                var page = new WorkspacePage { Owner = this, Title = "Copy Or Move Certificates" };
                var panel = new StackPanel { Margin = new Thickness(8) };
                Dialogs.Note(panel, $"{selected.Length} certificate(s) from {loadedLocation}\\{loadedStore}. " +
                    "Private key associations stay in the same machine/user context. " +
                    "Moving removes the source copy only after the destination is verified. " +
                    "Root/TrustedPeople imports change trust; service bindings are not updated.");

                // Offer a different destination store and an explicit copy or move mode.
                panel.Children.Add(Glyphs.Label("Destination Store (My = Personal)"));
                var destination = new ComboBox { ItemsSource = CertificateUtilities.StoreNames.Where(name =>
                    !string.Equals(name, loadedStore, StringComparison.OrdinalIgnoreCase)).ToArray(),
                    SelectedIndex = 0, Width = 240, HorizontalAlignment = HorizontalAlignment.Left };
                panel.Children.Add(destination);
                var mode = new ComboBox { ItemsSource = new[] { "Copy", "Move" }, SelectedIndex = 0,
                    Width = 120, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 6, 0, 6) };
                panel.Children.Add(mode);

                // Review selected certificate identities before starting the transfer.
                Dialogs.Note(panel, string.Join("\r\n", selected.Take(12).Select(row => row.Subject + " · " + row.Thumbprint)));
                var buttons = new WrapPanel();
                panel.Children.Add(buttons);
                Dialogs.Button(buttons, "_Continue", () => page.DialogResult = true);
                Dialogs.Button(buttons, "_Cancel", page.Close);
                page.Content = new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
                if (await page.ShowAsync() != true) return;

                // Execute the chosen transfer in the background and report individual outcomes.
                var target = (string)destination.SelectedItem;
                var move = mode.SelectedIndex == 1;
                var report = await Task.Run(() => CertificateUtilities.Transfer(loadedLocation, loadedStore, target,
                    selected, move, token));
                changed = true;
                record(report);
                Dialogs.Report(this, "Certificate Transfer Results", report);
                status.Text = "Transfer finished. Review individual results for failures or cancellation.";
            });
            if (changed) await Reload();
        }

        private async Task Remove()
        {
            // Track completed removal work so the displayed store can be reloaded.
            var changed = false;
            await Run("Removing selected certificates…", async token =>
            {
                // Confirm the selected store certificates and the scope of their removal.
                if (loadedStore == null) throw new ArgumentException("Load a Windows store first.");
                var selected = inventory.SelectedItems.Cast<InventoryCertificate>().ToArray();
                if (selected.Length == 0) throw new ArgumentException("Select certificates to remove.");
                if (!await Confirm("Remove certificates", $"Remove {selected.Length} certificate(s) " +
                    $"from {loadedLocation}\\{loadedStore}?\r\n" +
                    string.Join("\r\n", selected.Take(12).Select(row => row.Subject + " · " + row.Thumbprint)) +
                    "\r\nThis may break trust or service bindings. " +
                    "It does not revoke certificates or delete their private keys.")) return;

                // Remove certificates independently while retaining failures and cancellation in the report.
                var report = await Task.Run(() =>
                {
                    var text = new StringBuilder();
                    foreach (var row in selected)
                    {
                        if (token.IsCancellationRequested)
                        { text.AppendLine("Cancelled; remaining certificates were not attempted."); break; }
                        try
                        {
                            CertificateUtilities.WithCertificate(loadedLocation, loadedStore, row, true,
                                (store, certificate) => store.Remove(certificate));
                            text.AppendLine(row.Thumbprint + ": Removed");
                        }
                        catch (Exception error)
                        { text.AppendLine(row.Thumbprint + ": FAILED — " + CaAdministration.Error(error)); }
                    }
                    return text.ToString();
                });

                // Present the completed removal report before refreshing the inventory.
                changed = true;
                record(report);
                Dialogs.Report(this, "Removal results", report);
                status.Text = "Removal finished; see individual results.";
            });
            if (changed) await Reload();
        }

        private Task Export() => Run("Exporting certificate…", async token =>
        {
            // Offer private formats only for a single certificate with a key in the current source.
            var selected = inventory.SelectedItems.Cast<InventoryCertificate>().ToArray();
            if (selected.Length == 0) throw new ArgumentException("Select certificates to export.");
            var row = selected.Length == 1 ? selected[0] : null;
            var fileKey = loadedFile?.KeyCertificate(row);
            var traditional = CertificateFile.TraditionalFormat(fileKey);
            var filter = "DER Certificate (One)|*.cer|PEM Certificate(s)|*.pem|PKCS #7 Certificate(s)|*.p7b";
            if (row?.HasPrivateKey == true && (loadedStore != null || fileKey != null))
                filter += "|PFX With Private Key|*.pfx;*.p12";
            if (traditional != null)
                filter += "|PKCS #8 Key (PEM, Unencrypted)|*.key;*.pem|PKCS #8 Key (DER, Unencrypted)|*.p8;*.der" +
                    $"|{traditional} Key (PEM, Unencrypted)|*.key;*.pem|{traditional} Key (DER, Unencrypted)|*.der";
            var save = await FilePicker.ChooseSave(this, "certificate.cer", filter);
            if (save == null) return;
            if (string.Equals(loadedFile?.PfxPath, save.FileName, StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Choose a destination different from the open PFX file.");
            var format = (CertificateExportFormat)save.FilterIndex;
            if (format >= CertificateExportFormat.Pkcs8Pem)
            {
                // Write the selected private key on a worker and release plaintext buffers before returning.
                await Task.Run(() => CertificateFile.WritePrivateKey(fileKey, format, save.FileName,
                    save.Overwrite, token), token);
                status.Text = "Exported the unencrypted private key to " + save.FileName;
                return;
            }

            // Export one password-protected identity or the selected public certificates.
            byte[] bytes;
            if (format == CertificateExportFormat.Pfx)
            {
                var password = await Password("Protect the exported PFX", true);
                if (password == null) return;
                bytes = await Task.Run(() => fileKey?.Export(X509ContentType.Pfx, password) ??
                    CertificateUtilities.WithCertificate(loadedLocation, loadedStore, row, false,
                        (store, certificate) => certificate.Export(X509ContentType.Pfx, password)), token);
            }
            else bytes = CertificateUtilities.ExportPublic(selected.Select(row => row.Encoded), save.FilterIndex - 1);
            try
            {
                token.ThrowIfCancellationRequested();
                CertificateUtilities.WriteAtomic(save.FileName, bytes, save.Overwrite);
            }
            finally { if (format == CertificateExportFormat.Pfx) Array.Clear(bytes, 0, bytes.Length); }
            status.Text = (format == CertificateExportFormat.Pfx ?
                "Exported the selected certificate and its private key to " : "Exported ") + save.FileName;
        });

        private async Task<string> Password(string title, bool confirm)
        {
            // Build an in-workspace password form with optional confirmation.
            var window = new WorkspacePage { Owner = this, Title = Dialogs.Caption(title) };
            var panel = new StackPanel { Margin = new Thickness(8) };
            Dialogs.Note(panel, confirm ? "Enter and confirm a nonempty password." :
                "Enter the file password (may be empty).");
            var password = new PasswordBox { Margin = new Thickness(0, 0, 0, 6) };
            var repeat = new PasswordBox { Margin = new Thickness(0, 0, 0, 6) };

            // Apply current theme colors to the masked password inputs.
            foreach (var box in new[] { password, repeat })
            {
                box.SetResourceReference(BackgroundProperty, "Surface");
                box.SetResourceReference(ForegroundProperty, "Ink");
                box.SetResourceReference(BorderBrushProperty, "Border");
            }
            // Show confirmation only when required and provide inline validation feedback.
            panel.Children.Add(password);
            if (confirm) panel.Children.Add(repeat);
            var hint = new TextBlock { TextWrapping = TextWrapping.Wrap };
            panel.Children.Add(hint);
            var buttons = new WrapPanel { Margin = new Thickness(0, 6, 0, 0) };
            panel.Children.Add(buttons);
            Dialogs.Button(buttons, "_Continue", () =>
            {
                // Require matching nonempty passwords when protecting a new PFX export.
                if (confirm && (password.Password.Length == 0 || password.Password != repeat.Password))
                { hint.Text = "Passwords must match and cannot be empty."; return; }
                window.DialogResult = true;
            }).IsDefault = true;

            // Return only an accepted password and clear both input controls afterward.
            Dialogs.Button(buttons, "_Cancel", () => window.DialogResult = false);
            window.Content = panel;
            window.Loaded += (sender, e) => password.Focus();
            var result = await window.ShowAsync() == true ? password.Password : null;
            password.Clear();
            repeat.Clear();
            return result;
        }

        private void BuildTls()
        {
            // Collect the connection address, TLS server name, and timeout for the endpoint check.
            var header = new StackPanel();
            var page = Page("_TLS endpoint", header);
            Dialogs.Note(header, "Check the certificate presented on a TLS port such as HTTPS 443 or LDAPS 636. " +
                "Use a direct connection to verify the service binding.");
            var fields = new WrapPanel();
            header.Children.Add(fields);
            endpoint = new TextBox { Width = 220 };
            port = new TextBox { Text = "443", Width = 68 };
            serverName = new TextBox { Width = 220 };
            timeout = new TextBox { Text = "15", Width = 110 };
            Dialogs.StackedField(fields, "Connect to DNS name / IP", endpoint);
            Dialogs.StackedField(fields, "Port", port);
            Dialogs.StackedField(fields, "SNI / expected name (optional)", serverName);
            Dialogs.StackedField(fields, "Timeout (Seconds)", timeout);

            // Allow expected-certificate comparison and Windows revocation checking.
            expected = Dialogs.Field(header, "Expected SHA-1 or SHA-256 Thumbprint (Optional)");
            var options = new WrapPanel { Margin = new Thickness(0, 6, 0, 0) };
            header.Children.Add(options);
            checkRevocation = Check(options, "Check revocation with Windows", true);
            directTls = Check(options, "Bypass Manual Proxy for This Check");
            directTls.Loaded += (sender, args) => directTls.Visibility = NetworkAccess.Current.Address == null ?
                Visibility.Collapsed : Visibility.Visible;

            // Expose endpoint validation and deeper certificate revocation diagnostics.
            var actions = new WrapPanel();
            header.Children.Add(actions);
            Dialogs.Button(actions, "_Check endpoint", async () => await CheckEndpoint(), "PrimaryButton");
            var inspect = Dialogs.Button(actions, "CRL / chain _details…", () =>
            {
                // Pass the presented TLS certificate into the certificate validation workspace.
                if (tlsResult?.Certificate == null)
                { status.Text = "Check an endpoint that presents a certificate first."; return; }
                new ValidationWindow(tlsResult.Certificate, "TLS endpoint", oids) { Owner = this }.Show();
            });

            // Provide certificate, chain, and report exports from the last endpoint result.
            var leaf = Dialogs.Button(actions, "Export _certificate…", async () => await SaveTls(false));
            var chain = Dialogs.Button(actions, "Export _chain…", async () => await SaveTls(true));
            var report = Dialogs.Button(actions, "_Save report…", async () =>
                await SaveText(tlsOutput.Text, "tls-report.txt"));
            tlsOutput = Dialogs.OutputBox(monospace: true);
            void UpdateActions()
            {
                inspect.Visibility = leaf.Visibility = chain.Visibility = tlsResult?.Certificate == null ?
                    Visibility.Collapsed : Visibility.Visible;
                report.Visibility = tlsOutput.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
            }
            UpdateActions();
            tlsOutput.TextChanged += (sender, e) => UpdateActions();
            Dialogs.CertificateMenu(tlsOutput, () => tlsResult?.Certificate, ready: () => cancellation == null);
            page.Children.Add(tlsOutput);
            Dialogs.ScrollHeader(page, header);

            // Keep results tied to the connection and validation settings that produced them.
            void Invalidate(object sender, RoutedEventArgs e)
            {
                if (tlsResult == null && tlsOutput.Text.Length == 0) return;
                tlsResult = null;
                tlsOutput.ClearValue(TextBox.TextProperty);
                status.Text = "Settings changed. Check the endpoint again.";
            }
            foreach (var box in new[] { endpoint, port, serverName, expected, timeout }) box.TextChanged += Invalidate;
            foreach (var option in new[] { checkRevocation, directTls })
            {
                option.Checked += Invalidate;
                option.Unchecked += Invalidate;
            }
        }

        private Task CheckEndpoint() => Run("Connecting and validating TLS…", async token =>
        {
            // Clear the prior endpoint result and capture validated connection settings.
            tlsResult = null;
            tlsOutput.ClearValue(TextBox.TextProperty);
            if (!int.TryParse(port.Text, out var targetPort) || !int.TryParse(timeout.Text, out var seconds))
                throw new ArgumentException("Enter a numeric port and timeout.");
            var host = endpoint.Text;
            var name = serverName.Text;
            var hash = expected.Text;
            var revocation = checkRevocation.IsChecked == true;
            var direct = directTls.IsChecked == true;

            // Run the TLS probe asynchronously and summarize validation and fingerprint matching.
            tlsResult = await Task.Run(() => CertificateUtilities.Probe(host, targetPort, name,
                revocation, seconds, hash, token, oids, direct), token);
            var report = tlsResult.Report;
            TimeDisplay.Text(tlsOutput, () => report.ToString());
            status.Text = tlsResult.HandshakeCompleted ?
                (tlsResult.ExpectedCertificateMatches == false ? "TLS passed; expected certificate MISMATCH." :
                    "TLS validation passed." + (revocation ? "" : " Revocation was not checked.")) :
                "TLS validation failed or the endpoint could not be reached. See the report.";
        });

        private async Task SaveTls(bool chain)
        {
            // Export the collected chain or leaf certificate from the selected probe.
            var result = tlsResult;
            if (result?.Certificate == null)
            {
                status.Text = "No endpoint certificate is available.";
                return;
            }
            var path = await Dialogs.SaveFile(this, chain ? "tls-chain.p7b" : "tls-certificate.cer",
                chain ? "PKCS #7|*.p7b" : "DER certificate|*.cer", _ => chain ?
                    CertificateUtilities.ExportPublic(result.Chain.Count > 0 ? result.Chain : [result.Certificate], 2) :
                    result.Certificate, status);
            if (path != null) status.Text = "Saved " + path;
        }

        private void BuildChainFetch()
        {
            // Collect the URL and destination independently of the endpoint validation settings.
            var header = new StackPanel();
            var page = Page("_Fetch Chain", header);
            Dialogs.Note(header, "Save the TLS certificates sent by the server as .cer files, even if untrusted. " +
                "No certificates are installed.");
            chainUrl = Dialogs.Field(header, "HTTPS _URL", width: 640);
            chainUrl.ToolTip = "Only the host and port are used, for example https://server.example.com:443/.";
            var destination = new WrapPanel { Margin = new Thickness(0, 4, 0, 0) };
            header.Children.Add(destination);
            chainFolder = new TextBox { Width = 480 };
            chainFolder.SetBinding(ToolTipProperty, new Binding(nameof(TextBox.Text)) { Source = chainFolder });
            Dialogs.StackedField(destination, "_Output Folder", chainFolder);
            Dialogs.Button(destination, "_Browse…", async () =>
            {
                var picker = new FilePicker(foldersOnly: true) { Owner = this, FileName = chainFolder.Text };
                if (await picker.ShowAsync() == true) chainFolder.Text = picker.FileName;
            }).VerticalAlignment = VerticalAlignment.Bottom;

            // Route through the same manual proxy as the TLS check unless explicitly bypassed.
            var actions = new WrapPanel { Margin = new Thickness(0, 4, 0, 0) };
            header.Children.Add(actions);
            Dialogs.Button(actions, "Fetch and _Save", async () => await FetchChain(), "PrimaryButton");
            directFetch = Check(actions, "Bypass Manual Proxy");
            directFetch.VerticalAlignment = VerticalAlignment.Center;
            directFetch.Loaded += (sender, e) => directFetch.Visibility = NetworkAccess.Current.Address == null ?
                Visibility.Collapsed : Visibility.Visible;
            fetchOutput = Dialogs.OutputBox();
            page.Children.Add(fetchOutput);
            Dialogs.ScrollHeader(page, header, 90);

            // Discard the previous file list when the destination or connection changes.
            void Invalidate(object sender, RoutedEventArgs e)
            {
                if (fetchOutput.Text.Length == 0) return;
                fetchOutput.Clear();
                status.Text = "Settings changed. Fetch the chain again.";
            }
            chainUrl.TextChanged += Invalidate;
            chainFolder.TextChanged += Invalidate;
            directFetch.Checked += Invalidate;
            directFetch.Unchecked += Invalidate;
        }

        private Task FetchChain() => Run("Fetching the server certificate chain…", async token =>
        {
            // Keep network and filesystem work off the UI thread.
            fetchOutput.Clear();
            var url = chainUrl.Text;
            var folder = Environment.ExpandEnvironmentVariables(chainFolder.Text.Trim().Trim('"'));
            var direct = directFetch.IsChecked == true;
            var result = await Task.Run(() => CertificateUtilities.FetchChain(url, folder, direct, token), token);
            fetchOutput.Text = result.Report;
            status.Text = result.Summary;
        }, resolveNames: false);

        private void BuildEnrollment(string config)
        {
            // Arrange enrollment settings above response actions and diagnostic output.
            var body = new Grid();
            Page("_Request / install", body);
            var header = new StackPanel();
            body.RowDefinitions.Add(new RowDefinition { Height = new GridLength(3, GridUnitType.Star) });
            body.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            body.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star), MinHeight = 110 });
            Grid.SetRow(header, 1);
            body.Children.Add(header);

            // Create a scrolling request form and explain the key context requirements.
            var form = new StackPanel();
            var scroll = new ScrollViewer { Content = form, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
            body.Children.Add(scroll);
            Dialogs.Note(form, "Create a PKCS #10 CSR here, submit it to AD CS, then accept the issued response " +
                "on the same machine and key context. " +
                "Renewing a certificate does not automatically update service bindings.");

            // Collect subject, alternative names, and the requested key algorithm.
            subject = Dialogs.Field(form, "X.500 subject", "CN=server.example.com", width: 640);
            var names = new WrapPanel { Margin = new Thickness(0, 6, 0, 0) };
            form.Children.Add(names);
            dns = new TextBox { Width = 260, Height = 50, AcceptsReturn = true,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
            ips = new TextBox { Width = 180, Height = 50, AcceptsReturn = true, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
            algorithm = new ComboBox { Width = 165, SelectedIndex = 1,
                ItemsSource = new[] { "RSA 2048", "RSA 3072", "RSA 4096", "ECDSA P-256", "ECDSA P-384" } };
            Dialogs.StackedField(names, "DNS SANs (one per line)", dns);
            Dialogs.StackedField(names, "IP SANs (one per line)", ips);
            Dialogs.StackedField(names, "Key", algorithm);

            // Collect key storage, exportability, usage, and template settings.
            var options = new WrapPanel();
            form.Children.Add(options);
            machine = Check(options, "Machine key", true);
            exportable = Check(options, "Allow encrypted key export");
            serverAuth = Check(options, "Server authentication", true);
            clientAuth = Check(options, "Client authentication");
            template = Dialogs.Field(form, "AD CS template internal name or OID (optional)");

            // Provide request-settings preview and CSR creation actions.
            var generate = new WrapPanel { Margin = new Thickness(0, 6, 0, 0) };
            form.Children.Add(generate);
            Dialogs.Button(generate, "_Preview / save settings…", () =>
            {
                // Render validated request options as the INF that will drive certificate enrollment.
                try { Dialogs.Report(this, "Certificate request settings (INF)", Options().CreateInf()); }
                catch (Exception error) { status.Text = CaAdministration.Error(error); }
            });
            Dialogs.Button(generate, "_Create CSR…", async () => await CreateCsr(), "PrimaryButton");

            // Collect the target CA and an existing request file for submission.
            configuration = Dialogs.Field(form, "Certificate authority · SERVER\\CA name", config, width: 440);
            requestPath = Dialogs.Field(form, "PKCS #10 request file", width: 640);
            var submit = new WrapPanel { Margin = new Thickness(0, 6, 0, 0) };
            form.Children.Add(submit);
            Dialogs.Button(submit, "_Browse request…", async () =>
            {
                // Populate the request path from the chosen CSR file.
                var open = new FilePicker() { Filter = "Certificate request|*.req;*.csr;*.pem|All files|*.*" };
                if (await open.ShowAsync() == true) requestPath.Text = open.FileName;
            });
            Dialogs.Button(submit, "_Submit request…", async () => await SendRequest(false));

            // Pair a request ID input with retrieval of pending or issued responses.
            var request = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 6, 4) };
            submit.Children.Add(request);
            requestId = new TextBox { Width = 95, ToolTip = "Pending or issued request ID" };
            Dialogs.InlineField(request, "Request ID", requestId);
            Dialogs.Button(submit, "_Retrieve", async () => await SendRequest(true));

            // Place issued-response actions between the request form and enrollment output.
            var actions = new WrapPanel { Margin = new Thickness(0, 10, 0, 0) };
            header.Children.Add(actions);
            var saveIssued = Dialogs.Button(actions, "Save issued _certificate…", async () =>
            {
                // Save an issued certificate only when the last enrollment returned one.
                if (enrollmentResult?.Certificate == null) { status.Text = "No issued response is available."; return; }
                await Dialogs.SaveFile(this, "issued.cer", "DER certificate|*.cer",
                    _ => enrollmentResult.Certificate, status);
            });

            // Provide response installation, log export, and certificate viewing from enrollment results.
            Dialogs.Button(actions, "_Accept response file…", async () => await AcceptResponse());
            Dialogs.Button(actions, "Save _log…", async () => await SaveText(enrollmentOutput.Text, "enrollment-log.txt"));
            enrollmentOutput = Dialogs.OutputBox(monospace: true);
            saveIssued.Visibility = Visibility.Collapsed;
            enrollmentOutput.TextChanged += (sender, e) => saveIssued.Visibility =
                enrollmentResult?.Certificate == null ? Visibility.Collapsed : Visibility.Visible;
            Dialogs.CertificateMenu(enrollmentOutput, () => enrollmentResult?.Certificate,
                ready: () => cancellation == null);
            Dialogs.ComparisonMenu(enrollmentOutput, () => ComparisonSource.File(requestPath.Text.Trim()),
                () => !string.IsNullOrWhiteSpace(requestPath.Text), () => cancellation == null, "CSR ");
            Grid.SetRow(enrollmentOutput, 2);
            body.Children.Add(enrollmentOutput);

            // An issued certificate belongs to one CA and request.
            foreach (var input in new[] { configuration, requestId, requestPath, template })
                input.TextChanged += (sender, e) =>
                {
                    if (enrollmentResult == null) return;
                    enrollmentResult = null;
                    enrollmentOutput.Clear();
                    status.Text = "Request changed. Submit or retrieve the request again.";
                };
        }

        private CsrOptions Options() => new CsrOptions
        {
            Subject = subject.Text.Trim(), DnsNames = dns.Text, IpAddresses = ips.Text, Template = template.Text.Trim(),
            Algorithm = (string)algorithm.SelectedItem, Machine = machine.IsChecked == true,
            Exportable = exportable.IsChecked == true, ServerAuthentication = serverAuth.IsChecked == true,
            ClientAuthentication = clientAuth.IsChecked == true
        };

        private Task CreateCsr() => Run("Creating certificate request…", async token =>
        {
            // Validate request settings and confirm key creation before generating the CSR.
            var options = Options();
            var inf = options.CreateInf();
            var save = await FilePicker.ChooseSave(this, "certificate.req", "Certificate request|*.req;*.csr");
            if (save == null) return;
            if (!await Confirm("Create private key and CSR", "Create a new " + options.Algorithm + " key in the " +
                (options.Machine ? "LOCAL MACHINE" : "CURRENT USER") + " context on " + Environment.MachineName +
                "?\r\n\r\n" + inf)) return;

            // Keep the generated CSR path ready for submission and show the creation output.
            enrollmentResult = null;
            enrollmentOutput.Clear();
            requestId.Clear();
            enrollmentOutput.Text = await Enrollment.CreateRequest(inf, save.FileName, save.Overwrite, token);
            requestPath.Text = save.FileName;
            status.Text = "CSR created. The private key remains in Windows; submit the request when ready.";
        });

        private Task SendRequest(bool retrieve) => Run(
            retrieve ? "Retrieving request…" : "Submitting request…", async token =>
        {
            // Validate the CA target and request ID or file before submitting or retrieving.
            var config = CaDirectory.RequireConfiguration(configuration.Text.Trim());
            var id = 0;
            if (retrieve && (!int.TryParse(requestId.Text, out id) || id < 1))
                throw new ArgumentException("Enter a positive request ID.");

            // Confirm new submissions with their selected template before contacting the CA.
            var bytes = retrieve ? null : await ReadInput(requestPath.Text, token);
            var templateName = retrieve ? "" : CsrOptions.ValidateTemplate(template.Text.Trim());
            if (!retrieve && !await Confirm("Submit request to AD CS", "CA: " + config + "\r\nRequest: " + requestPath.Text +
                "\r\nTemplate: " + (templateName.Length == 0 ? "From request / CA policy" : templateName))) return;

            // Clear stale enrollment output and publish the complete CA response.
            enrollmentResult = null;
            enrollmentOutput.Clear();
            var response = await Task.Run(() => Enrollment.Request(config, bytes, id, templateName), token);
            requestId.Text = response.RequestId.ToString();
            enrollmentResult = response;
            enrollmentOutput.Text = enrollmentResult.Report;
            record(enrollmentResult.Report);
            status.Text = "Request " + enrollmentResult.RequestId + ": " +
                CaAdministration.RequestDisposition(enrollmentResult.Disposition);
        });

        private async Task AcceptResponse()
        {
            // Confirm response installation in the original user or machine key context.
            var open = new FilePicker() { Filter = "Certificate / chain response|*.cer;*.crt;*.p7b;*.p7c;*.pem|All files|*.*" };
            if (await open.ShowAsync() != true) return;
            var context = machine.IsChecked == true ? "-machine" : "-user";
            if (!await Confirm("Accept issued response", "Install " + open.FileName +
                " and associate it with the matching private key in the " +
                (context == "-machine" ? "LOCAL MACHINE" : "CURRENT USER") +
                " context?\r\nRun this on the CSR's original machine. " +
                "Service bindings must be updated separately.")) return;
            await Run("Accepting certificate response…", async token =>
            {
                // Accept the response through certreq and explain where to inspect the installed key pair.
                enrollmentResult = null;
                enrollmentOutput.Clear();
                enrollmentOutput.Text = await Enrollment.RunCertReq("-accept -q " + context + " " +
                    ToolWindow.QuoteArgument(Path.GetFullPath(open.FileName)), token);
                status.Text = "Response accepted. Reload the Personal store to inspect the certificate and key.";
            });
        }

        private Task SaveText(string text, string filename) =>
            Dialogs.SaveFile(this, filename, "Text / INF|*.txt;*.inf|All files|*.*",
                _ => Encoding.UTF8.GetBytes(text), status);
    }
}
