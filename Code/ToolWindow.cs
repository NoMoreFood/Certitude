//
// Copyright (c) Bryan Berns.
// Licensed under GPLv3. See LICENSE.md.
//

using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;

namespace Certitude
{
    internal sealed class ToolWindow : WorkspacePage
    {
        private readonly string config;
        private readonly string[] configurations;
        private readonly bool allAuthorities;
        private readonly Action<string> record;
        private readonly TextBox folder;
        private readonly PasswordBox password;
        private readonly TextBox output;
        private readonly TextBlock status;
        private readonly StackPanel editor;
        private readonly StringBuilder pending = new StringBuilder();
        private readonly object outputLock = new object();
        private readonly DispatcherTimer timer;
        private readonly Button cancel;
        private CancellationTokenSource cancellation;
        private bool busy;

        public ToolWindow(CertificateStore store, Action<string> log, Action openProxy)
        {
            // Keep endpoint diagnostics available for every connection scope.
            config = store?.Configuration;
            configurations = store?.Configurations;
            allAuthorities = store?.IsAllAuthorities == true;
            record = log;
            Title = store == null ? "Advanced Tools" : "Advanced Tools — " + config;
            var layout = new DockPanel { Margin = new Thickness(8) };
            editor = new StackPanel();
            DockPanel.SetDock(editor, Dock.Top);
            layout.Children.Add(editor);
            var network = new WrapPanel();
            editor.Children.Add(network);
            Dialogs.Button(network, "SCEP _Tester…", () => new ScepPage(record) { Owner = this }.Show());
            Dialogs.Button(network, "Network Pro_xy…", openProxy);
            if (store == null)
            {
                Dialogs.Note(editor, "Connect to a certificate authority to access CA maintenance.");
                Content = layout;
                return;
            }

            // Expose only maintenance operations supported by the connected targets.
            Dialogs.Note(editor, allAuthorities ? "Check connectivity to every connected CA, including CAs " +
                "unavailable to certificate queries. Connect to one CA for backups and local database maintenance.\n" +
                string.Join("\n", configurations) : "Choose a maintenance operation. Database, backup and " +
                "configuration operations require this machine's active CA and administrator rights. " +
                "Connectivity checks support remote CAs.");

            if (!allAuthorities)
            {
                // Collect the destination folder and optional private-key backup password.
                folder = Dialogs.Field(editor, "Backup / Results Parent Folder (Existing Local Folder)",
                    Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), width: 640);
                password = new PasswordBox { Width = 380, HorizontalAlignment = HorizontalAlignment.Left };
                var label = Glyphs.Label("Private-Key Backup Password (CA And Private Key Backup Only)");
                label.Target = password;
                label.Margin = new Thickness(0, 5, 0, 3);
                editor.Children.Add(label);
                editor.Children.Add(password);
            }

            // Expose the supported maintenance operations with their descriptions.
            var actions = new WrapPanel { Margin = new Thickness(0, 6, 0, 0) };
            editor.Children.Add(actions);
            foreach (MaintenanceOperation operation in Enum.GetValues(typeof(MaintenanceOperation)))
            {
                if (allAuthorities && operation != MaintenanceOperation.Health) continue;
                var button = Dialogs.Button(actions, CaMaintenance.Caption(operation), async () => await Execute(operation));
                button.Tag = operation;
                button.ToolTip = CaMaintenance.Description(operation);
            }
            // Keep operation status and output export controls beneath the maintenance form.
            if (!allAuthorities) Dialogs.Note(editor,
                "Each operation shows its target, destination and downtime before making changes. " +
                "Compaction creates a backup first. Offline maintenance must finish before leaving this page.");
            var footer = new StackPanel { Margin = new Thickness(0, 6, 0, 0) };
            DockPanel.SetDock(footer, Dock.Bottom);
            layout.Children.Add(footer);
            status = new TextBlock { Text = "Ready", TextWrapping = TextWrapping.Wrap };
            footer.Children.Add(status);
            var controls = new WrapPanel();
            footer.Children.Add(controls);
            cancel = Dialogs.Button(controls, "Cancel Remaining CAs", () =>
            {
                cancellation?.Cancel();
                cancel.IsEnabled = false;
                status.Text = "Cancelling after the current CA connectivity checks finish…";
            }, "HideWhenDisabled");
            cancel.IsEnabled = false;
            if (!allAuthorities) cancel.Visibility = Visibility.Collapsed;
            var save = Dialogs.Button(controls, "_Save Visible Output", async () => await Dialogs.SaveFile(this,
                "Certitude-maintenance.txt", "Text|*.txt", _ => Encoding.UTF8.GetBytes(output.Text), status),
                "HideWhenDisabled");
            save.IsEnabled = false;

            // Provide a scrolling console-style output area for maintenance results.
            output = Dialogs.OutputBox(monospace: true);
            output.TextChanged += (sender, e) => save.IsEnabled = output.Text.Length > 0;
            layout.Children.Add(output);
            Content = layout;
            Dialogs.ScrollHeader(layout, editor);

            // Batch output updates and prevent navigation before maintenance restores the service.
            timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(150) };
            timer.Tick += (sender, e) => Drain();
            Closing += (sender, e) =>
            {
                if (!busy) return;
                e.Cancel = true;
                status.Text = cancellation != null ? "Wait for the current CA connectivity checks to finish." :
                    "Wait For Maintenance To Finish And Certificate Services To Be Restored.";
            };
        }

        public static string QuoteArgument(string value)
        {
            // Quote a Windows process argument while preserving embedded quotes and backslashes.
            var result = new StringBuilder("\"");
            var slashes = 0;
            foreach (var character in value)
            {
                if (character == '\\') { slashes++; continue; }
                result.Append('\\', character == '"' ? slashes * 2 + 1 : slashes);
                result.Append(character);
                slashes = 0;
            }
            return result.Append('\\', slashes * 2).Append('"').ToString();
        }

        private async Task Execute(MaintenanceOperation operation)
        {
            // Prevent overlapping maintenance and capture the backup password for this operation.
            if (busy || allAuthorities && operation != MaintenanceOperation.Health) return;
            using var cursor = BusyCursor.Enter();
            busy = true;
            editor.IsEnabled = false;
            var secret = operation == MaintenanceOperation.BackupCa ? password.Password : null;
            try
            {
                if (operation == MaintenanceOperation.Health)
                {
                    // Keep remote checks independent and retain their output when another CA fails.
                    output.Clear();
                    timer.Start();
                    status.Text = "Checking CA connectivity…";
                    using var request = new CancellationTokenSource();
                    cancellation = request;
                    cancel.IsEnabled = true;
                    var report = await Task.Run(() => CaAdministration.RunAuthorities(configurations, target =>
                    {
                        var plan = CaMaintenance.Prepare(operation, target, null);
                        CaMaintenance.Execute(plan, null, Queue);
                        return new TimeReport("Connectivity checks completed.");
                    }, request.Token, Queue));
                    Queue(report.ToString());
                    status.Text = "Connectivity checks finished. Review the output for errors or skipped CAs.";
                    return;
                }

                // Prepare the target and destination, then confirm the concrete maintenance plan.
                status.Text = "Preparing " + CaMaintenance.Caption(operation) + "…";
                var directory = folder.Text;
                if (operation == MaintenanceOperation.BackupCa && string.IsNullOrWhiteSpace(secret))
                    throw new ArgumentException("Enter a password to protect the CA private-key backup.");
                var plan = await Task.Run(() => CaMaintenance.Prepare(operation, config, directory));
                if (!await Dialogs.Confirm(this, "Review CA Maintenance", plan.Review))
                { status.Text = "Cancelled. No Changes Made."; return; }

                // Run maintenance in the background while periodically displaying its output.
                status.Text = CaMaintenance.Caption(operation) + "…";
                output.Clear();
                timer.Start();
                await Task.Run(() => CaMaintenance.Execute(plan, secret, Queue));
                status.Text = CaMaintenance.Caption(operation) + " Completed";
            }
            catch (Exception error)
            {
                // Show the failure both in the status line and the captured output.
                status.Text = CaAdministration.Error(error);
                Queue("FAILED: " + status.Text);
            }
            finally
            {
                // Flush remaining output, clear backup credentials, and restore the editor.
                timer.Stop();
                Drain();
                cancellation = null;
                cancel.IsEnabled = false;
                if (operation == MaintenanceOperation.BackupCa) password.Clear();
                busy = false;
                editor.IsEnabled = true;
                record(status.Text);
            }
        }

        private void Queue(string text)
        {
            // Bound queued worker output while synchronizing access with the UI thread.
            const int maxPendingChars = 64_000;
            lock (outputLock)
            {
                pending.AppendLine(text);
                if (pending.Length > maxPendingChars) pending.Remove(0, pending.Length - maxPendingChars);
            }
        }

        private void Drain()
        {
            // Drain queued output in one update and cap the visible preview size.
            string text;
            lock (outputLock) { text = pending.ToString(); pending.Clear(); }
            if (text.Length == 0) return;
            const int maxPreviewChars = 200_000, retainedChars = 120_000;
            if (output.Text.Length + text.Length > maxPreviewChars)
                output.Text = "Earlier Output Omitted From Preview.\r\n" +
                    output.Text.Substring(Math.Max(0, output.Text.Length - retainedChars));
            output.AppendText(text);
            output.ScrollToEnd();
        }
    }
}
