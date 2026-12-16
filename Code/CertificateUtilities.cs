//
// Copyright (c) Bryan Berns.
// Licensed under GPLv3. See LICENSE.md.
//

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Certitude
{
    internal sealed class InventoryCertificate
    {
        public byte[] Encoded { get; set; }
        public string Subject { get; set; }
        public string Issuer { get; set; }
        public string FriendlyName { get; set; }
        public string Thumbprint { get; set; }
        public string Sha256 { get; set; }
        public string SerialNumber { get; set; }
        public string AlternativeNames { get; set; }
        public string Purposes { get; set; }
        public string Template { get; set; }
        internal OidNames Oids { get; set; }
        public string Algorithm { get; set; }
        public int KeyBits { get; set; }
        public string Signature { get; set; }
        public bool HasPrivateKey { get; set; }
        public bool IsCa { get; set; }
        public DateTime NotBefore { get; set; }
        public DateTime NotAfter { get; set; }
        public string Findings { get; set; }
        public string Validity => NotBefore > DateTime.UtcNow ? "Not yet valid" :
            NotAfter <= DateTime.UtcNow ? "Expired" : "Within validity dates";
        public int DaysLeft => (int)Math.Ceiling((NotAfter - DateTime.UtcNow).TotalDays);

        public bool Matches(string text, int validity, int key, DateTime now)
        {
            // Apply private-key and validity filters before searching certificate metadata.
            if (key == 1 && !HasPrivateKey || key == 2 && HasPrivateKey) return false;
            if (validity == 1 && NotAfter > now || validity == 2 &&
                (NotAfter <= now || NotAfter > now.AddDays(30)) || validity == 3 &&
                (NotAfter <= now || NotAfter > now.AddDays(90)) || validity == 4 && NotBefore <= now) return false;

            // Search the displayed identities, names, purposes, and diagnostic findings.
            return string.IsNullOrWhiteSpace(text) || new[] { Subject, Issuer, FriendlyName, Thumbprint, Sha256,
                SerialNumber, AlternativeNames, Purposes, Template, Algorithm, Signature, Findings }.Any(value =>
                    (value ?? "").IndexOf(text.Trim(), StringComparison.OrdinalIgnoreCase) >= 0);
        }
    }

    internal sealed class TlsProbeResult
    {
        public TimeReport Report { get; set; }
        public byte[] Certificate { get; set; }
        public List<byte[]> Chain { get; } = new List<byte[]>();
        public SslPolicyErrors PolicyErrors { get; set; }
        public bool HandshakeCompleted { get; set; }
        public bool? ExpectedCertificateMatches { get; set; }
    }

    internal static class CertificateUtilities
    {
        public static readonly string[] StoreNames = { "My", "WebHosting", "CA", "Root", "TrustedPeople",
            "TrustedPublisher", "Disallowed", "Request" };

        public static InventoryCertificate Describe(X509Certificate2 certificate, OidNames names = null)
        {
            // Capture certificate metadata independently of the native certificate lifetime.
            names ??= OidNames.Windows;
            var item = new InventoryCertificate
            {
                Encoded = certificate.RawData, Subject = certificate.Subject, Issuer = certificate.Issuer,
                FriendlyName = certificate.FriendlyName, Thumbprint = certificate.Thumbprint,
                SerialNumber = certificate.SerialNumber, HasPrivateKey = certificate.HasPrivateKey,
                NotBefore = certificate.NotBefore.ToUniversalTime(), NotAfter = certificate.NotAfter.ToUniversalTime(),
                Algorithm = names.Name(certificate.PublicKey.Oid.Value, 3),
                Signature = names.Name(certificate.SignatureAlgorithm.Value, 4), Oids = names, Template = "",
                AlternativeNames = "", Purposes = "All purposes (no EKU restriction)"
            };

            // Calculate a strong fingerprint and obtain the key size when its provider supports it.
            item.Sha256 = Sha256(item.Encoded);
            try
            {
                using var rsa = certificate.GetRSAPublicKey();
                using var ec = certificate.GetECDsaPublicKey();
                using var dsa = certificate.GetDSAPublicKey();
                item.KeyBits = rsa?.KeySize ?? ec?.KeySize ?? dsa?.KeySize ?? 0;
            }
            catch (CryptographicException) { }

            // Decode extensions that supply inventory fields while retaining decoding failures.
            var notes = new List<string>();
            foreach (var extension in certificate.Extensions.Cast<X509Extension>())
            {
                try
                {
                    if (extension.Oid.Value == "2.5.29.17") item.AlternativeNames = extension.Format(false);
                    if (extension.Oid.Value == "2.5.29.19")
                        item.IsCa = new X509BasicConstraintsExtension(
                            extension, extension.Critical).CertificateAuthority;
                    if (extension.Oid.Value == "1.3.6.1.4.1.311.21.7" ||
                        extension.Oid.Value == "1.3.6.1.4.1.311.20.2" && item.Template.Length == 0)
                        item.Template = names.FormatExtension(extension).Split(new[] { '\r', '\n' })[0];
                    if (extension.Oid.Value == "2.5.29.37")
                        item.Purposes = string.Join("; ", new X509EnhancedKeyUsageExtension(extension,
                            extension.Critical).EnhancedKeyUsages.Cast<Oid>().Select(oid =>
                                names.Describe(oid.Value, 7)));
                }
                catch (CryptographicException) { notes.Add("Cannot decode extension " + extension.Oid.Value); }
            }
            // Flag basic algorithm concerns without treating them as a trust validation result.
            if (certificate.SignatureAlgorithm.Value is "1.2.840.113549.1.1.4" or "1.2.840.113549.1.1.5" or
                "1.2.840.10040.4.3" or "1.2.840.10045.4.1")
                notes.Add("Legacy MD5/SHA-1 signature");
            if (certificate.PublicKey.Oid.Value == "1.2.840.113549.1.1.1" && item.KeyBits > 0 && item.KeyBits < 2048)
                notes.Add("RSA key below 2048 bits");
            if (item.KeyBits == 0) notes.Add("Key size unavailable");
            item.Findings = string.Join("; ", notes);
            return item;
        }

        public static TimeReport Details(InventoryCertificate item)
        {
            // Summarize identity, validity, keys, and intended purposes for the details view.
            var text = new TimeReport();
            text.AppendLine("Subject: " + item.Subject).AppendLine("Issuer: " + item.Issuer);
            text.AppendLine("Friendly Name: " + item.FriendlyName).AppendLine("Serial: " + item.SerialNumber);
            text.AppendLine("SHA-1 Thumbprint: " + item.Thumbprint).AppendLine("SHA-256: " + item.Sha256);
            text.Append("Validity: ").AppendTime(item.NotBefore).Append(" to ").AppendTime(item.NotAfter)
                .AppendLine(" · " + item.Validity);
            text.AppendLine($"Public Key: {item.Algorithm} · {item.KeyBits} bits · Signature: {item.Signature}");
            text.AppendLine("Private Key Association: " +
                (item.HasPrivateKey ? "Present; access not yet tested" : "Absent"));
            text.AppendLine("Certificate Authority: " + item.IsCa).AppendLine("Purposes: " + item.Purposes);
            text.AppendLine("Certificate Template: " + item.Template);

            // Add OID context and qualify the scope of the inventory findings.
            var names = item.Oids ?? OidNames.Windows;
            text.AppendLine("OID Resolution: " + names.Status);
            text.AppendLine("Certificate Object Identifiers:").AppendLine(names.Identifiers(item.Encoded));
            text.AppendLine("Review Findings: " +
                (item.Findings.Length == 0 ? "None from the basic checks" : item.Findings));
            text.AppendLine("Validity dates and basic findings do not establish trust or revocation status.");

            // Append readable extension details from the captured certificate bytes.
            using (var certificate = new X509Certificate2(item.Encoded))
                foreach (var extension in certificate.Extensions.Cast<X509Extension>())
                {
                    text.AppendLine().AppendLine(names.Describe(extension.Oid.Value, 6) +
                        (extension.Critical ? " · Critical" : ""));
                    text.Append(() => names.FormatExtension(extension)).AppendLine();
                }
            return text;
        }

        public static List<InventoryCertificate> ReadStore(StoreLocation location, string name, CancellationToken token,
            OidNames names = null)
        {
            // Refresh OID names and read the existing store without retaining native certificates.
            names = names?.Refresh() ?? OidNames.Local;
            token.ThrowIfCancellationRequested();
            using var store = new X509Store(name, location);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            var certificates = store.Certificates;
            try { return DescribeAll(certificates, token, names); }
            finally { foreach (var certificate in certificates) certificate.Dispose(); }
        }

        internal static byte[] ReadBytes(string path, int maximumMegabytes = 32, CancellationToken token = default)
        {
            // Bound file input before allocation and detect incomplete reads while honoring cancellation.
            token.ThrowIfCancellationRequested();
            using var stream = File.OpenRead(path);
            if (stream.Length > maximumMegabytes * 1024L * 1024)
                throw new InvalidDataException("Select a file no larger than " + maximumMegabytes + " MB.");
            var bytes = new byte[(int)stream.Length];
            var offset = 0;
            while (offset < bytes.Length)
            {
                token.ThrowIfCancellationRequested();
                var count = stream.Read(bytes, offset, Math.Min(64 * 1024, bytes.Length - offset));
                if (count == 0) throw new EndOfStreamException("The selected file changed while it was being read.");
                offset += count;
            }
            token.ThrowIfCancellationRequested();
            return bytes;
        }

        private static byte[] DecodeUnarmored(byte[] bytes, out string text)
        {
            // Skip text conversion for binary ASN.1 sequences, including large CRLs.
            text = null;
            if (bytes.Length > 0 && bytes[0] == 0x30) return bytes;
            using var reader = new StreamReader(new MemoryStream(bytes), Encoding.ASCII, true);
            text = reader.ReadToEnd().Trim();
            if (text.StartsWith("-----BEGIN", StringComparison.Ordinal)) return null;
            return Regex.IsMatch(text, @"\A[A-Za-z0-9+/=\s]+\z") ? Convert.FromBase64String(text) : bytes;
        }

        internal static byte[] DecodeObject(byte[] bytes, params string[] labels)
        {
            var decoded = DecodeObject(bytes, out var label);
            CheckLabel(label, labels);
            return decoded;
        }

        internal static void CheckLabel(string label, params string[] labels)
        {
            if (label != null && !labels.Contains(label))
                throw new ArgumentException("The PEM label does not match the expected object type.");
        }

        internal static byte[] DecodeObject(byte[] bytes, out string label)
        {
            // Require one complete object and preserve its label for the typed reader.
            label = null;
            var decoded = DecodeUnarmored(bytes, out var text);
            if (decoded != null) return decoded;
            var match = Regex.Match(text,
                @"\A-----BEGIN ([A-Z0-9]+(?: [A-Z0-9]+)*)-----([A-Za-z0-9+/=\s]+)-----END \1-----\z");
            if (!match.Success)
                throw new ArgumentException("Select one complete DER, base64 or PEM object with a matching footer.");
            label = match.Groups[1].Value;
            return Convert.FromBase64String(match.Groups[2].Value);
        }

        internal static List<InventoryCertificate> DescribeAll(X509Certificate2Collection certificates,
            CancellationToken token, OidNames names)
        {
            // Describe certificates with cancellation support and order them by expiration.
            var rows = new List<InventoryCertificate>(certificates.Count);
            foreach (var certificate in certificates)
            {
                token.ThrowIfCancellationRequested();
                rows.Add(Describe(certificate, names));
            }
            return rows.OrderBy(row => row.NotAfter).ToList();
        }

        internal static byte[] Der(byte tag, params byte[][] values)
        {
            // Wrap the payload in a DER tag and canonical length prefix.
            var length = values.Sum(value => value.Length);
            var header = new List<byte> { tag };
            if (length < 128) header.Add((byte)length);
            else
            {
                var octets = new List<byte>();
                for (var left = length; left > 0; left >>= 8) octets.Add((byte)left);
                octets.Reverse();
                header.Add((byte)(0x80 | octets.Count));
                header.AddRange(octets);
            }
            foreach (var value in values) header.AddRange(value);
            return header.ToArray();
        }

        internal static X509Certificate2 SingleCertificate(byte[] encoded)
        {
            // Require one public certificate and transfer ownership only after checking the full input.
            if (encoded == null || X509Certificate2.GetCertContentType(encoded) != X509ContentType.Cert)
                throw new ArgumentException("Select a single public certificate in DER or PEM format.");
            var certificate = new X509Certificate2(encoded);
            try
            {
                if (!certificate.RawData.SequenceEqual(encoded))
                    throw new ArgumentException("Select a single encoded certificate without trailing data.");
                return certificate;
            }
            catch { certificate.Dispose(); throw; }
        }

        internal static byte[] SingleContainer(byte[] encoded)
        {
            // Skip one PKCS #7 or PFX sequence. BER streaming encoders may nest indefinite-length containers.
            var position = 0;
            var depth = 0;
            do
            {
                if (position + 1 < encoded.Length && (encoded[position] & 0x20) != 0 && encoded[position + 1] == 0x80)
                {
                    depth++;
                    position += 2;
                }
                else if (depth > 0 && position + 1 < encoded.Length &&
                    encoded[position] == 0 && encoded[position + 1] == 0)
                {
                    depth--;
                    position += 2;
                }
                else
                {
                    OidNames.ReadElement(encoded, ref position, encoded.Length, out var end);
                    position = end;
                }
            } while (depth > 0);
            if (encoded[0] != 0x30 || position != encoded.Length)
                throw new ArgumentException("Select one certificate container without trailing data.");
            return encoded;
        }

        public static byte[] DecodePublicPem(byte[] bytes)
        {
            // Windows collection import can silently discard data following a single certificate.
            static byte[] Check(byte[] encoded, X509ContentType expected = X509ContentType.Unknown)
            {
                var kind = X509Certificate2.GetCertContentType(encoded);
                if (expected != X509ContentType.Unknown && kind != expected)
                    throw new ArgumentException("The PEM contents do not match the public certificate label.");
                if (kind == X509ContentType.Cert)
                {
                    using var certificate = SingleCertificate(encoded);
                }
                return kind is X509ContentType.Pkcs7 or X509ContentType.Pkcs12 ? SingleContainer(encoded) : encoded;
            }

            // Recognize public PEM blocks while rejecting unsupported private-key PEM input.
            var decoded = DecodeUnarmored(bytes, out var text);
            if (decoded != null) return Check(decoded);
            var matches = Regex.Matches(text,
                @"\G\s*-----BEGIN ((?:X509 )?CERTIFICATE|PKCS7)-----([A-Za-z0-9+/=\s]+)-----END \1-----\s*");
            if (matches.Count == 0 || matches.Cast<Match>().Sum(match => match.Length) != text.Length)
                throw new ArgumentException("Use a certificate/PKCS #7 PEM file, or a PFX for private keys.");

            // Combine multiple public PEM blocks into a single importable PKCS #7 payload.
            var collection = new X509Certificate2Collection();
            try
            {
                foreach (Match match in matches)
                {
                    // Validate the payload before importing so public armor cannot conceal a private-key container.
                    var encoded = Convert.FromBase64String(match.Groups[2].Value);
                    var expected = match.Groups[1].Value == "PKCS7" ?
                        X509ContentType.Pkcs7 : X509ContentType.Cert;
                    Check(encoded, expected);
                    if (matches.Count == 1) return encoded;
                    collection.Import(encoded, null, X509KeyStorageFlags.EphemeralKeySet);
                }
                return collection.Export(X509ContentType.Pkcs7);
            }
            finally { foreach (var certificate in collection) certificate.Dispose(); }
        }

        public static string Import(byte[] bytes, string password, StoreLocation location,
            string name, bool exportable, CancellationToken token)
        {
            // Open the selected destination store for a cancellable import.
            token.ThrowIfCancellationRequested();
            using var store = new X509Store(name, location);
            store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
            var certificates = new X509Certificate2Collection();
            var report = new StringBuilder($"Import destination: {location}\\{name}\r\n");
            try
            {
                // Persist imported keys in the selected user or machine scope.
                var flags = X509KeyStorageFlags.PersistKeySet | (location == StoreLocation.LocalMachine ?
                    X509KeyStorageFlags.MachineKeySet : X509KeyStorageFlags.UserKeySet);
                if (exportable) flags |= X509KeyStorageFlags.Exportable;
                certificates.Import(bytes, password, flags);

                // Report each import independently and stop remaining additions on cancellation.
                foreach (var certificate in certificates)
                {
                    if (token.IsCancellationRequested)
                    {
                        report.AppendLine("Cancelled; remaining certificates were not added to the store.");
                        break;
                    }
                    try { store.Add(certificate); report.AppendLine(certificate.Thumbprint + ": Imported"); }
                    catch (Exception error)
                    {
                        report.AppendLine(certificate.Thumbprint + ": FAILED — " + CaAdministration.Error(error));
                    }
                }
                return report + "Private keys loaded from PFX are persisted. Service bindings are unchanged.";
            }
            finally { foreach (var certificate in certificates) certificate.Dispose(); }
        }

        [DllImport("crypt32.dll", SetLastError = true)]
        private static extern IntPtr CertFindCertificateInStore(IntPtr store, int encoding, int flags, int findType,
            IntPtr certificate, IntPtr previous);
        [DllImport("crypt32.dll")]
        private static extern bool CertFreeCertificateContext(IntPtr certificate);
        [DllImport("crypt32.dll", SetLastError = true)]
        private static extern bool CertAddCertificateContextToStore(IntPtr store, IntPtr certificate,
            int disposition, IntPtr context);

        private static X509Certificate2 FindCertificate(X509Store store, X509Certificate2 expected)
        {
            // Resolve the live context directly so key associations and editable properties come from the store.
            const int findExisting = 13 << 16, notFound = unchecked((int)0x80092004);
            var context = CertFindCertificateInStore(store.StoreHandle, 1, 0, findExisting,
                expected.Handle, IntPtr.Zero);
            if (context == IntPtr.Zero)
            {
                var error = Marshal.GetLastWin32Error();
                if (error != notFound) throw new Win32Exception(error);
                throw new InvalidOperationException("The certificate is no longer in this store. Reload it.");
            }

            // X509Certificate2 owns a duplicate of the returned context.
            try { return new X509Certificate2(context); }
            finally { CertFreeCertificateContext(context); }
        }

        public static void WithCertificate(StoreLocation location, string name, InventoryCertificate row,
            bool writable, Action<X509Store, X509Certificate2> action) =>
            WithCertificate(location, name, row, writable, (store, certificate) =>
            {
                action(store, certificate);
                return 0;
            });

        public static T WithCertificate<T>(StoreLocation location, string name, InventoryCertificate row,
            bool writable, Func<X509Store, X509Certificate2, T> action)
        {
            // Open the requested store with only the access required by the operation.
            using var store = new X509Store(name, location);
            store.Open((writable ? OpenFlags.ReadWrite : OpenFlags.ReadOnly) | OpenFlags.OpenExistingOnly);
            using var selected = new X509Certificate2(row.Encoded);
            using var certificate = FindCertificate(store, selected);
            return action(store, certificate);
        }

        public static string Transfer(StoreLocation location, string source, string destination,
            IEnumerable<InventoryCertificate> selected, bool move, CancellationToken token)
        {
            // Open both stores once for the batch and require a distinct destination.
            if (string.Equals(source, destination, StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Choose a different destination store.");
            using var origin = new X509Store(source, location);
            using var target = new X509Store(destination, location);
            origin.Open((move ? OpenFlags.ReadWrite : OpenFlags.ReadOnly) | OpenFlags.OpenExistingOnly);
            target.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
            return $"{location}\\{source} → {location}\\{destination}\r\n" +
                Transfer(origin, target, selected, move, token);
        }

        internal static string Transfer(X509Store source, X509Store target, IEnumerable<InventoryCertificate> selected,
            bool move, CancellationToken token)
        {
            // Process each distinct certificate independently while honoring cancellation.
            var report = new StringBuilder();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var row in selected)
            {
                if (token.IsCancellationRequested)
                { report.AppendLine("Cancelled; remaining certificates were not attempted."); break; }
                if (!seen.Add(row.Thumbprint)) continue;
                try
                {
                    // Reject duplicates atomically, including certificates added by another writer.
                    using var expected = new X509Certificate2(row.Encoded);
                    using var certificate = FindCertificate(source, expected);
                    const int addNew = 1, alreadyExists = unchecked((int)0x80092005);
                    if (!CertAddCertificateContextToStore(target.StoreHandle, certificate.Handle, addNew, IntPtr.Zero))
                    {
                        var error = Marshal.GetLastWin32Error();
                        if (error != alreadyExists) throw new Win32Exception(error);
                        throw new InvalidOperationException("Already in the destination; source retained.");
                    }

                    // Remove the source only after verifying the live destination and its key association.
                    using var copied = FindCertificate(target, expected);
                    if (certificate.HasPrivateKey && !copied.HasPrivateKey)
                        throw new InvalidOperationException(
                            "Private key association was not retained; source retained.");
                    if (move) source.Remove(certificate);
                    report.AppendLine(row.Thumbprint + (move ? ": Moved" : ": Copied"));
                }
                catch (Exception error)
                { report.AppendLine(row.Thumbprint + ": FAILED — " + CaAdministration.Error(error)); }
            }
            return report.ToString();
        }

        public static string TestPrivateKey(X509Certificate2 certificate)
        {
            // Require a private key and generate a fresh challenge to check its usability.
            if (!certificate.HasPrivateKey)
                throw new InvalidOperationException("No private key is associated with this certificate.");
            var challenge = new byte[32];
            using (var random = RandomNumberGenerator.Create()) random.GetBytes(challenge);
            bool matched;

            // Sign and verify the challenge with the matching RSA or ECDSA key pair.
            using (var rsa = certificate.GetRSAPrivateKey())
            using (var ec = certificate.GetECDsaPrivateKey())
            {
                if (rsa != null)
                {
                    using var publicKey = certificate.GetRSAPublicKey();
                    matched = publicKey.VerifyData(challenge, rsa.SignData(challenge, HashAlgorithmName.SHA256,
                        RSASignaturePadding.Pkcs1), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                }
                else if (ec != null)
                {
                    using var publicKey = certificate.GetECDsaPublicKey();
                    matched = publicKey.VerifyData(challenge, ec.SignData(challenge, HashAlgorithmName.SHA256),
                        HashAlgorithmName.SHA256);
                }
                else throw new NotSupportedException("The access test supports RSA and ECDSA signing keys.");
            }
            // Report a mismatch or qualify what successful private-key access establishes.
            if (!matched)
                throw new CryptographicException("The private key does not match the certificate's public key.");
            return "Private key is accessible to the current identity and matches the certificate. " +
                "A random challenge was signed and verified; " +
                "service-account access and other key usages were not tested.";
        }

        public static byte[] ExportPublic(IEnumerable<byte[]> certificates, int format)
        {
            // Validate selection counts and encode DER or PEM exports directly.
            var rows = certificates.ToArray();
            if (rows.Length == 0) throw new ArgumentException("Select at least one certificate.");
            if (format == 0 && rows.Length != 1)
                throw new ArgumentException("DER exports require one selected certificate.");
            if (format == 0) return rows[0];
            if (format == 1) return Encoding.ASCII.GetBytes(string.Concat(rows.Select(bytes =>
                "-----BEGIN CERTIFICATE-----\r\n" +
                Convert.ToBase64String(bytes, Base64FormattingOptions.InsertLineBreaks) +
                "\r\n-----END CERTIFICATE-----\r\n")));
            if (format != 2) throw new ArgumentException("Unknown export format.");

            // Build a disposable certificate collection for a PKCS #7 export.
            var collection = new X509Certificate2Collection();
            try
            {
                foreach (var bytes in rows) collection.Add(new X509Certificate2(bytes));
                return collection.Export(X509ContentType.Pkcs7);
            }
            finally { foreach (var certificate in collection) certificate.Dispose(); }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool MoveFileEx(string source, string destination, uint flags);

        public static void PublishFile(string temporary, string path, bool overwrite)
        {
            // An unconfirmed destination must still be absent when the file is published.
            if (overwrite && File.Exists(path)) File.Replace(temporary, path, null);
            else File.Move(temporary, path);
        }

        public static void WriteAtomic(string path, byte[] bytes, bool overwrite = false, bool privateKey = false)
        {
            // Write beside the destination and replace it only after the complete file is ready.
            var temporary = Path.Combine(Path.GetDirectoryName(path), Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                if (privateKey)
                {
                    // Keep the owner's private ACL through publication, including when replacing a shared file.
                    using var identity = WindowsIdentity.GetCurrent();
                    var security = new FileSecurity();
                    security.SetAccessRuleProtection(true, false);
                    security.AddAccessRule(new FileSystemAccessRule(identity.User, FileSystemRights.FullControl,
                        AccessControlType.Allow));

                    // Write directly from the caller's clearable buffer.
                    using (var stream = new FileStream(temporary, FileMode.CreateNew, FileSystemRights.Write,
                        FileShare.None, 1, FileOptions.None, security))
                        stream.Write(bytes, 0, bytes.Length);
                    const uint replaceExisting = 1;
                    if (!MoveFileEx(temporary, path, overwrite ? replaceExisting : 0))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    return;
                }
                File.WriteAllBytes(temporary, bytes);
                PublishFile(temporary, path, overwrite);
            }
            finally { if (File.Exists(temporary)) File.Delete(temporary); }
        }

        public static void ExportInventory(IEnumerable<InventoryCertificate> rows, string path, bool overwrite)
        {
            // Serialize the inventory fields with CSV escaping and a UTF-8 signature.
            var utc = TimeDisplay.Current.UseUtc;
            var zone = utc ? "UTC" : "Local";
            var csv = new StringBuilder("Subject,Issuer,Friendly name,Serial number,Thumbprint,SHA256," +
                $"Valid from ({zone}),Expires ({zone}),Private key,CA,Algorithm,Key bits,Signature,SAN,EKU,Findings\r\n");
            foreach (var row in rows)
                csv.AppendLine(string.Join(",", new[] { row.Subject, row.Issuer, row.FriendlyName, row.SerialNumber,
                    row.Thumbprint, row.Sha256,
                    TimeDisplay.Stamp(row.NotBefore, utc), TimeDisplay.Stamp(row.NotAfter, utc),
                    row.HasPrivateKey.ToString(), row.IsCa.ToString(), row.Algorithm, row.KeyBits.ToString(),
                    row.Signature, row.AlternativeNames, row.Purposes, row.Findings }.Select(CertificateStore.Csv)));
            WriteAtomic(path, new UTF8Encoding(true).GetPreamble()
                .Concat(Encoding.UTF8.GetBytes(csv.ToString())).ToArray(), overwrite);
        }

        public static string NormalizeHost(string value, bool wildcard = false)
        {
            // Normalize IP or internationalized DNS names and reject URL-style input.
            value = (value ?? "").Trim();
            if (IPAddress.TryParse(value, out var address)) return address.ToString();
            var prefix = wildcard && value.StartsWith("*.", StringComparison.Ordinal) ? "*." : "";
            var host = prefix.Length > 0 ? value.Substring(2) : value;
            host = new IdnMapping().GetAscii(host.TrimEnd('.'));
            if (host.Length == 0 || host.Length > 253 || host.Split('.').Any(part =>
                part.Length == 0 || part.Length > 63 ||
                !Regex.IsMatch(part, @"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$")))
                throw new ArgumentException("Enter a DNS hostname or IP address, without a URL, port or path.");
            return prefix + host.ToLowerInvariant();
        }

        public static async Task<TlsProbeResult> Probe(string host, int port, string serverName,
            bool revocation, int seconds, string expectedThumbprint, CancellationToken token, OidNames names = null,
            bool direct = false)
        {
            // Validate the endpoint, expected name, timeout, and optional certificate fingerprint.
            names = names?.Refresh() ?? OidNames.Local;
            host = NormalizeHost(host);
            serverName = NormalizeHost(string.IsNullOrWhiteSpace(serverName) ? host : serverName);
            if (port is < 1 or > 65535 || seconds is < 1 or > 120)
                throw new ArgumentException("Use port 1–65535 and timeout 1–120 seconds.");
            var expected = Regex.Replace(expectedThumbprint ?? "", @"[\s:]", "").ToUpperInvariant();
            if (expected.Length > 0 && !Regex.IsMatch(expected, @"^(?:[0-9A-F]{40}|[0-9A-F]{64})$"))
                throw new ArgumentException("The expected thumbprint must be SHA-1 (40 hex digits) or SHA-256 (64).");

            // Initialize a diagnostic report before connecting.
            token.ThrowIfCancellationRequested();
            InventoryCertificate leafInfo = null;
            var result = new TlsProbeResult { PolicyErrors = SslPolicyErrors.RemoteCertificateNotAvailable };
            var report = new TimeReport($"TLS endpoint: {host}:{port}\r\nSNI / expected name: {serverName}\r\n")
                .Append("Checked: ").AppendTime(DateTime.UtcNow).AppendLine()
                .AppendLine($"Revocation: {(revocation ? "Windows online check" : "NOT CHECKED")}");
            try
            {
                await Handshake(host, port, serverName, revocation, seconds, token, report, direct,
                    (sender, certificate, chain, errors) =>
                {
                    // Capture the presented certificate and Windows policy result for diagnosis.
                    result.PolicyErrors = errors;
                    report.AppendLine("Windows TLS policy: " + errors);
                    if (certificate != null)
                    {
                        result.Certificate = certificate.GetRawCertData();
                        using var leaf = new X509Certificate2(result.Certificate);
                        leafInfo = Describe(leaf, names);
                        report.AppendLine().AppendLine(Details(leafInfo));
                    }
                    // Record the Windows-built chain and each element validation result.
                    if (chain != null)
                    {
                        report.AppendLine("Windows-built chain (may include cached/downloaded issuers):");
                        foreach (var element in chain.ChainElements.Cast<X509ChainElement>())
                        {
                            result.Chain.Add(element.Certificate.RawData);
                            report.AppendLine("  " + element.Certificate.Subject);
                            foreach (var state in element.ChainElementStatus)
                                report.AppendLine("    " + state.Status + ": " +
                                    state.StatusInformation.Trim());
                        }
                    }
                    // Capture diagnostics while preserving the normal TLS validation decision.
                    return errors == SslPolicyErrors.None;
                }).ConfigureAwait(false);
                result.HandshakeCompleted = true;
            }
            catch (TimeoutException error) { report.AppendLine(error.Message); }
            catch (Exception error) when (error is SocketException or IOException or AuthenticationException or
                InvalidOperationException or CryptographicException)
            {
                report.AppendLine("TLS connection rejected/failed: " + error.Message);
            }

            // Compare the presented certificate against the optional expected fingerprint.
            token.ThrowIfCancellationRequested();
            if (leafInfo != null && expected.Length > 0)
            {
                result.ExpectedCertificateMatches = expected ==
                    (expected.Length == 40 ? leafInfo.Thumbprint : leafInfo.Sha256);
                report.AppendLine("Expected certificate thumbprint: " +
                    (result.ExpectedCertificateMatches.Value ? "MATCH" : "MISMATCH"));
            }
            // Finish the report with the scope of the endpoint check.
            report.AppendLine("The check ends at the TLS handshake. STARTTLS and client authentication " +
                "are outside its scope.");
            report.AppendLine("A certificate installed or renewed in a store " +
                "may still require a service binding update.");
            result.Report = report;
            return result;
        }

        private static async Task Handshake(string host, int port, string serverName, bool revocation, int seconds,
            CancellationToken token, TimeReport report, bool direct, RemoteCertificateValidationCallback validate)
        {
            // Close the socket on cancellation so connection and handshake waits can end.
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            using var client = new TcpClient(Socket.OSSupportsIPv6 ?
                AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork);
            deadline.CancelAfter(TimeSpan.FromSeconds(seconds));
            using var registration = deadline.Token.Register(client.Close);
            try
            {
                // End the connection after TLS negotiation without sending application data or client credentials.
                if (client.Client.AddressFamily == AddressFamily.InterNetworkV6) client.Client.DualMode = true;
                await NetworkAccess.Current.ConnectTls(client, host, port, report, deadline.Token, direct)
                    .ConfigureAwait(false);
                using var ssl = new SslStream(client.GetStream(), false, validate);
                await ssl.AuthenticateAsClientAsync(serverName, new X509CertificateCollection(),
                    SslProtocols.None, revocation).ConfigureAwait(false);
                deadline.Token.ThrowIfCancellationRequested();
                report.AppendLine($"Negotiated: {ssl.SslProtocol}; " +
                    $"{ssl.CipherAlgorithm} {ssl.CipherStrength} bits; " +
                    $"hash {ssl.HashAlgorithm}; exchange {ssl.KeyExchangeAlgorithm}");
            }
            catch (Exception error) when (deadline.IsCancellationRequested)
            {
                // Closing a pending .NET Framework socket can surface as a connection error.
                token.ThrowIfCancellationRequested();
                throw new TimeoutException("Connection or handshake timed out.", error);
            }
        }

        internal static async Task<(string Summary, string Report)> FetchChain(string url, string folder,
            bool direct, CancellationToken token)
        {
            // Use the URL authority for both the connection and SNI. Never request or log the resource.
            if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
                !uri.IsWellFormedOriginalString() || uri.UserInfo.Length != 0 || uri.Port < 1)
                throw new ArgumentException("Enter an HTTPS URL without credentials, such as https://server:443/.");
            var host = NormalizeHost(uri.IdnHost);
            if (!Directory.Exists(folder)) throw new DirectoryNotFoundException("Select an existing output folder.");
            folder = Path.GetFullPath(folder);
            var report = new TimeReport().AppendLine("TLS endpoint: " + uri.Authority);
            var presented = new List<byte[]>();
            var policy = SslPolicyErrors.RemoteCertificateNotAvailable;

            // Accept an untrusted certificate only on this handshake-only connection.
            await Handshake(host, uri.Port, host, false, 15, token, report, direct,
                (sender, certificate, chain, errors) =>
            {
                if (certificate == null) return false;
                policy = errors;
                presented.Add(certificate.GetRawCertData());

                // Framework SslStream places the peer's store in ExtraStore. ChainElements can add local issuers.
                if (chain != null)
                    foreach (var extra in chain.ChainPolicy.ExtraStore) presented.Add(extra.RawData);
                return true;
            }).ConfigureAwait(false);
            if (presented.Count == 0) throw new AuthenticationException("The server did not present a certificate.");

            // Keep validation warnings separate from the outcome of saving the presented certificates.
            var output = new TimeReport().AppendLine("Windows TLS policy: " + policy + " (revocation not checked)");
            if (policy != SslPolicyErrors.None)
                output.AppendLine("Verify the SHA-256 fingerprints independently before trusting these certificates.");
            output.AppendLine().AppendLine("Output folder: " + folder)
                .AppendLine("Files are named by SHA-256 fingerprint, starting with the server certificate.");
            var summary = SaveChain(presented, folder, output, token);
            if (policy != SslPolicyErrors.None) summary += " Windows reported certificate errors.";
            return (summary, output.AppendLine().Append(report).ToString());
        }

        internal static string SaveChain(IEnumerable<byte[]> presented, string folder, TimeReport report,
            CancellationToken token)
        {
            // Check the entire set for conflicts before publishing any files. The leaf can also be in ExtraStore.
            var pending = new List<(string Path, byte[] Bytes)>();
            var count = 0;
            foreach (var group in presented.GroupBy(Sha256))
            {
                token.ThrowIfCancellationRequested();
                var bytes = group.First();
                using var certificate = new X509Certificate2(bytes);
                var name = $"{++count:D2}-{group.Key}.cer";
                var file = new FileInfo(Path.Combine(folder, name));
                if (file.Exists)
                {
                    if (file.Length != bytes.Length || !File.ReadAllBytes(file.FullName).SequenceEqual(bytes))
                        throw new IOException("A different file already exists at " + file.FullName);
                }
                else if (Directory.Exists(file.FullName))
                    throw new IOException("A folder already exists at " + file.FullName);
                else pending.Add((file.FullName, bytes));
                report.AppendLine().AppendLine(certificate.Subject).AppendLine(name);
            }

            // Never replace a file that appeared after the check.
            foreach (var file in pending)
            {
                token.ThrowIfCancellationRequested();
                WriteAtomic(file.Path, file.Bytes);
            }
            if (pending.Count == 0) return "All certificates are already saved.";
            if (count == 1) return "Saved the server certificate. No issuers were presented.";
            return pending.Count == count ? $"Saved {count} certificates." :
                $"Saved {pending.Count} of {count} certificates. The rest were already saved.";
        }

        internal static string Sha256(byte[] bytes)
        {
            using var hash = SHA256.Create();
            return BitConverter.ToString(hash.ComputeHash(bytes)).Replace("-", "");
        }
    }
}
