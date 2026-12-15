//
// Copyright (c) Bryan Berns.
// Licensed under GPLv3. See LICENSE.md.
//

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;

namespace Certitude
{
    public static class Glyphs
    {
        public const string Document = "\uE8A5", Certificate = "\uE8A6", Search = "\uE721", Filter = "\uE71C",
            Calendar = "\uE787", Check = "\uE73E", Pending = "\uE823", Block = "\uE8F8", Warning = "\uE7BA",
            Cancel = "\uE711", Delete = "\uE74D", Copy = "\uE8C8", Save = "\uE74E", Import = "\uE8B5",
            Open = "\uE8DA", Edit = "\uE70F", Settings = "\uE713", Refresh = "\uE72C", Key = "\uE72E",
            Back = "\uE72B", Forward = "\uE72A", List = "\uE8A9", Connect = "\uE703", Theme = "\uE706",
            SelectAll = "\uE8B3", More = "\uE712", Person = "\uE77B", Statistics = "\uE9D9", Compare = "\uE8AB";
        public static readonly DependencyProperty IconProperty = DependencyProperty.RegisterAttached(
            "Icon", typeof(string), typeof(Glyphs), new PropertyMetadata(""));
        public static string GetIcon(DependencyObject target) => (string)target.GetValue(IconProperty);
        public static void SetIcon(DependencyObject target, string value) => target.SetValue(IconProperty, value);

        public static string ForCaption(string caption)
        {
            // Prefer action-specific glyphs after removing access-key markers from the caption.
            var text = caption.Replace("_", "").ToLowerInvariant();
            if (text.StartsWith("delete") || text.StartsWith("remove")) return Delete;
            if (text.StartsWith("revoke")) return Block;
            if (text.StartsWith("cancel") || text.StartsWith("deny")) return Cancel;
            if (text == "back" || text.StartsWith("newer")) return Back;
            if (text.StartsWith("back up") || text.StartsWith("export") || text.StartsWith("save")) return Save;
            if (text.StartsWith("import") || text.StartsWith("accept response")) return Import;
            if (text.StartsWith("copy")) return Copy;
            if (text.Contains("compar") || text.StartsWith("swap")) return Compare;
            if (text.StartsWith("open") || text.StartsWith("browse")) return Open;
            if (text.StartsWith("load") || text.StartsWith("retrieve") || text.StartsWith("refresh")) return Refresh;
            if (text.StartsWith("friendly") || text.StartsWith("edit") || text.StartsWith("set ")) return Edit;
            if (text.StartsWith("continue") || text.StartsWith("issue ") || text.StartsWith("submit") ||
                text.Contains("check") || text.Contains("validat")) return Check;

            // Use field-related glyphs when no action verb identifies the control.
            if (text.Contains("search") || text.Contains("find")) return Search;
            if (text.Contains("key") || text.Contains("password")) return Key;
            if (text.Contains("expir") || text.Contains("date") || text.Contains("time")) return Calendar;
            if (text.Contains("subject") || text.Contains("requester")) return Person;
            if (text.Contains("store") || text.Contains("file")) return Open;
            if (text.Contains("settings") || text.Contains("configuration")) return Settings;
            if (text.Contains("certificate") || text.Contains("enroll")) return Certificate;
            return "";
        }

        public static Label Label(string text, bool inline = false)
        {
            // Create a title-cased label with the appropriate inline or stacked spacing.
            var label = new Label { Content = Dialogs.Caption(text) };
            label.SetResourceReference(FrameworkElement.StyleProperty,
                inline ? "InlineFieldLabelStyle" : "FieldLabelStyle");
            return label;
        }
    }

    internal static class Dialogs
    {
        public static string Caption(string text) => Regex.Replace(text, @"[A-Za-z][A-Za-z_']*", match =>
        {
            // Title-case ordinary words while preserving acronyms, date tokens, and mnemonic positions.
            var word = match.Value;
            var plain = word.Replace("_", "");
            if (plain is "Certitude" or "SANs" or "CRLs" or "CAs" or "IDs" or "yyyy" or "dd" or "mm" or "ss" ||
                plain.All(char.IsUpper)) return word;
            var result = char.ToUpperInvariant(plain[0]) + plain.Substring(1).ToLowerInvariant();
            for (var i = 0; i < word.Length; i++) if (word[i] == '_') result = result.Insert(i, "_");
            return result;
        });

        public static Button Button(Panel panel, string caption, Action click, string style = null)
        {
            // Create a glyph button whose spacing matches its toolbar placement.
            var button = new Button
            {
                Content = Caption(caption), Margin = DockPanel.GetDock(panel) == Dock.Right ?
                    new Thickness(6, 0, 0, 0) : new Thickness(0, 0, 6, 4)
            };
            if (style != null) button.SetResourceReference(FrameworkElement.StyleProperty, style);
            Glyphs.SetIcon(button, Glyphs.ForCaption(caption));
            button.Click += (sender, e) => click();
            panel.Children.Add(button);
            return button;
        }

        public static WrapPanel RightActions(DockPanel panel)
        {
            // Dock a consistently aligned action group beside a stretching input field.
            var actions = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
            DockPanel.SetDock(actions, Dock.Right);
            panel.Children.Add(actions);
            return actions;
        }

        public static void ScrollHeader(DockPanel layout, FrameworkElement header, double bodyHeight = 120,
            double minimumHeight = 90)
        {
            // Scroll headers while reserving room for results and bottom-docked status controls.
            var index = layout.Children.IndexOf(header);
            layout.Children.Remove(header);
            var scroll = new ScrollViewer { Content = header, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled };
            DockPanel.SetDock(scroll, Dock.Top);
            layout.Children.Insert(index, scroll);
            void Resize() => scroll.MaxHeight = Math.Max(minimumHeight, layout.ActualHeight - bodyHeight -
                layout.Children.OfType<FrameworkElement>().Where(item => DockPanel.GetDock(item) == Dock.Bottom)
                    .Sum(item => item.ActualHeight + item.Margin.Top + item.Margin.Bottom));
            layout.SizeChanged += (sender, e) => Resize();
            foreach (var footer in layout.Children.OfType<FrameworkElement>()
                .Where(item => DockPanel.GetDock(item) == Dock.Bottom))
                footer.SizeChanged += (sender, e) => Resize();
        }

        public static TextBox OutputBox(double height = double.NaN, Thickness margin = default, bool monospace = false)
        {
            // Wrap prose and let console-style reports scroll horizontally.
            var box = new TextBox { IsReadOnly = true, AcceptsReturn = true, Height = height, Margin = margin,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
            if (monospace)
            {
                box.FontFamily = new System.Windows.Media.FontFamily("Consolas");
                box.HorizontalScrollBarVisibility = ScrollBarVisibility.Auto;
            }
            else box.TextWrapping = TextWrapping.Wrap;
            return box;
        }

        public static void StackedField(Panel panel, string label, FrameworkElement control)
        {
            // Align labeled controls along the bottom of a wrapping form row.
            var field = new StackPanel { Width = control.Width, Margin = new Thickness(0, 0, 8, 4),
                VerticalAlignment = VerticalAlignment.Bottom };
            var caption = Glyphs.Label(label);
            caption.Target = control;
            AutomationProperties.SetLabeledBy(control, caption);
            caption.Margin = new Thickness(0, 0, 0, 3);
            field.Children.Add(caption);
            field.Children.Add(control);
            panel.Children.Add(field);
        }

        public static void InlineField(Panel panel, string caption, FrameworkElement control, Thickness? margin = null)
        {
            var label = Glyphs.Label(caption, true);
            label.Target = control;
            if (margin.HasValue) label.Margin = margin.Value;
            AutomationProperties.SetLabeledBy(control, label);
            panel.Children.Add(label);
            panel.Children.Add(control);
        }

        public static TextBox Field(Panel panel, string label, string value = "", bool multiline = false,
            double width = 480, bool dateTime = false)
        {
            // Keep single-line fields compact while giving multiline editors the available reading space.
            var caption = Glyphs.Label(label);
            if (label.Contains("UTC")) TimeDisplay.Label(caption, ContentControl.ContentProperty, Caption(label));
            caption.Margin = new Thickness(0, 5, 0, 3);
            panel.Children.Add(caption);
            TextBox box = dateTime ? new DateTimePicker() : new TextBox();
            box.Text = value;
            box.AcceptsReturn = multiline;
            box.Height = multiline ? 88 : double.NaN;
            box.Width = multiline ? double.NaN : width;
            box.HorizontalAlignment = multiline ? HorizontalAlignment.Stretch : HorizontalAlignment.Left;
            box.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
            box.HorizontalScrollBarVisibility = ScrollBarVisibility.Auto;
            if (!multiline || dateTime) box.SetBinding(FrameworkElement.MaxWidthProperty,
                new Binding("ActualWidth") { Source = panel });
            caption.Target = box;
            AutomationProperties.SetLabeledBy(box, caption);
            panel.Children.Add(box);
            return box;
        }

        public static void Note(Panel panel, string text) => panel.Children.Add(new TextBlock
        {
            Text = text, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 5, 0, 6)
        });

        public static Task<bool> Confirm(DependencyObject owner, string action, string config,
            IEnumerable<int> ids, string detail)
        {
            // Summarize selected request IDs and operation scope for confirmation.
            var list = ids.ToArray();
            return Confirm(owner, "Confirm " + action, $"{action}: {list.Length:N0} selected record(s)\r\nCA: {config}\r\n" +
                "Request IDs: " + string.Join(", ", list.Take(20)) + (list.Length > 20 ? ", …" : "") +
                "\r\n\r\n" + detail);
        }

        public static Task<bool> Confirm(DependencyObject owner, string title, string text,
            CancellationToken token = default) => Confirm(owner, title, () => text, token);
        public static async Task<bool> Confirm(DependencyObject owner, string title, Func<string> text,
            CancellationToken token = default)
        {
            // Present confirmation in the main workspace with explicit continue and cancel actions.
            var page = new WorkspacePage { Owner = owner, Title = Caption(title) };
            var layout = new DockPanel { Margin = new Thickness(8) };
            var buttons = new WrapPanel();
            DockPanel.SetDock(buttons, Dock.Bottom);
            layout.Children.Add(buttons);
            Button(buttons, "_Continue", () => page.DialogResult = true);
            Button(buttons, "_Cancel", page.Close);
            var output = OutputBox(margin: new Thickness(0, 0, 0, 8));
            TimeDisplay.Text(output, text);
            layout.Children.Add(output);
            page.Content = layout;
            var result = page.ShowAsync();
            using var cancelled = token.Register(() => page.Dispatcher.BeginInvoke(new Action(page.Close)));
            return await result == true;
        }

        public static async Task<string> Prompt(DependencyObject owner, string title, string label,
            string value, bool multiline = false)
        {
            // Return the entered value only when the workspace form is accepted.
            var page = new FormDialog(title, new[] { label }, new[] { value }, multiline) { Owner = owner };
            return await page.ShowAsync() == true ? page.Values[0] : null;
        }

        public static void Report(DependencyObject owner, string title, string text, ComparisonSource comparison = null) =>
            Report(owner, title, () => text, comparison);
        public static void Report(DependencyObject owner, string title, TimeReport text, ComparisonSource comparison = null) =>
            Report(owner, title, () => text.ToString(), comparison);
        public static void Report(DependencyObject owner, string title, Func<string> text, ComparisonSource comparison = null)
        {
            // Create a workspace report with save and back controls.
            var page = new WorkspacePage { Owner = owner, Title = Caption(title) };
            var layout = new DockPanel { Margin = new Thickness(8) };
            var output = OutputBox(margin: new Thickness(0, 0, 0, 6), monospace: true);
            TimeDisplay.Text(output, text);
            if (comparison != null) ComparisonMenu(output, () => comparison, () => true);
            var buttons = new WrapPanel();
            DockPanel.SetDock(buttons, Dock.Bottom);
            layout.Children.Add(buttons);
            Button(buttons, "_Save", async () => await SaveFile(page, "Certitude-log.txt", "Text|*.txt",
                _ => Encoding.UTF8.GetBytes(output.Text)));

            // Show report text in a scrolling read-only pane.
            Button(buttons, "_Back", page.Close);
            layout.Children.Add(output);
            page.Content = layout;
            page.Show();
        }

        public static async Task Certificate(DependencyObject owner, byte[] encoded, OidNames names = null,
            bool refreshNames = true)
        {
            // Decode certificate details in the background before opening their workspace page.
            var window = (MainWindow)Application.Current.MainWindow;
            if (owner is WorkspacePage page && window.ActivePage != page) return;
            var navigation = window.NavigationVersion;
            using var cursor = BusyCursor.Enter();
            try
            {
                var details = await Task.Run(() => DetailsWindow.Describe(encoded,
                    refreshNames ? names?.Refresh() ?? OidNames.Local : names ?? OidNames.Windows));
                if (window.NavigationVersion == navigation)
                    new DetailsWindow(0, details) { Owner = owner }.Show();
            }
            catch (Exception error)
            {
                if (window.NavigationVersion == navigation) window.Notify(CaAdministration.Error(error));
            }
        }

        public static void WindowsCertificate(DependencyObject owner, byte[] encoded)
        {
            // Own the decoded certificate only for the lifetime of the native viewer call.
            try
            {
                using (var certificate = new X509Certificate2(encoded)) WindowsCertificate(owner, certificate);
            }
            catch (Exception error) { ((MainWindow)Application.Current.MainWindow).Notify(CaAdministration.Error(error)); }
        }

        public static void WindowsCertificate(DependencyObject owner, X509Certificate2 certificate)
        {
            // Use a normal cursor and the application window as owner of the Windows viewer.
            using (BusyCursor.Suspend())
            {
                var window = Window.GetWindow(owner) ?? Application.Current.MainWindow;
                X509Certificate2UI.DisplayCertificate(certificate, new System.Windows.Interop.WindowInteropHelper(window).Handle);
            }
        }

        public static void CertificateMenu(FrameworkElement target, Func<byte[]> certificate,
            Action view = null, Func<bool> ready = null)
        {
            // Attach native certificate viewing to an existing workspace control.
            var menu = new ContextMenu();
            target.ContextMenu = menu;
            var viewer = MenuItem(menu, "Open In _Windows Certificate Viewer", Glyphs.Certificate, "Windows",
                view ?? (() => WindowsCertificate(target, certificate())));
            bool Update()
            {
                // Hide certificate-only actions when the control has no certificate to display.
                var available = certificate() != null;
                viewer.IsEnabled = available && (ready?.Invoke() ?? true);
                return FilterMenu(menu, item => item != viewer || available);
            }
            // Preserve text copy and selection commands alongside certificate actions.
            if (target is TextBox text)
            {
                menu.Items.Add(new Separator());
                TextCommands(menu, text, accessKeys: true);
            }
            // Refresh menu applicability and suppress menus with no visible actions.
            target.ContextMenuOpening += (sender, e) => { if (!Update()) e.Handled = true; };
            menu.Opened += (sender, e) => { if (!Update()) menu.IsOpen = false; };
            Update();
            ComparisonMenu(target, () => ComparisonSource.Encoded(certificate(),
                ((MainWindow)Application.Current.MainWindow).ActivePage?.Title ?? "Selected Certificate"),
                () => certificate() != null, ready);
        }

        private static void TextCommands(ContextMenu menu, TextBox text, bool accessKeys = false)
        {
            // Direct editing commands to the text box even while its menu has focus.
            void Add(RoutedUICommand command, string caption = null) => menu.Items.Add(
                new MenuItem { Header = caption ?? command.Text, Command = command, CommandTarget = text });
            if (!text.IsReadOnly) Add(ApplicationCommands.Cut);
            Add(ApplicationCommands.Copy, accessKeys ? "_Copy" : null);
            if (!text.IsReadOnly) Add(ApplicationCommands.Paste);
            Add(ApplicationCommands.SelectAll, accessKeys ? "Select _All" : null);
        }

        public static void ComparisonMenu(FrameworkElement target, Func<ComparisonSource> source,
            Func<bool> available, Func<bool> ready = null, string artifact = "")
        {
            // Preserve normal text editing commands when adding the first explicit menu to an editor.
            if (target.ContextMenu == null && target is TextBox text)
            {
                target.ContextMenu = new ContextMenu();
                TextCommands(target.ContextMenu, text);
            }
            // Offer the same two destinations from certificate, request, template, and CRL surfaces.
            var menu = target.ContextMenu ??= new ContextMenu();
            menu.Items.Add(new Separator());
            var first = MenuItem(menu, "Use " + artifact + "As Comparison _Basis", Glyphs.Compare, "Comparison basis",
                () => ((MainWindow)Application.Current.MainWindow).OpenComparison(source()));
            var second = MenuItem(menu, "Compare " + artifact + "_With Basis", Glyphs.Compare, "Comparison with",
                () => ((MainWindow)Application.Current.MainWindow).OpenComparison(source(), false));
            void Update()
            {
                var visible = available();
                first.IsEnabled = second.IsEnabled = visible && (ready?.Invoke() ?? true);
                FilterMenu(menu, item => item == first || item == second ? visible :
                    item.Visibility == Visibility.Visible);
            }
            target.ContextMenuOpening += (sender, e) => Update();
            menu.Opened += (sender, e) => Update();
        }

        public static Task<string> ExportCertificate(DependencyObject owner, byte[] encoded, string fileName) =>
            SaveFile(owner, fileName, "DER Certificate|*.cer|PEM Certificate|*.pem",
                format => CertificateUtilities.ExportPublic([encoded], format - 1));

        public static async Task<string> SaveFile(DependencyObject owner, string fileName, string filter,
            Func<int, byte[]> contents, TextBlock status = null)
        {
            // Generate the selected format only after the user accepts the destination.
            var picker = await FilePicker.ChooseSave(owner, fileName, filter);
            if (picker == null) return null;
            try
            {
                CertificateUtilities.WriteAtomic(picker.FileName, contents(picker.FilterIndex), picker.Overwrite);
                return picker.FileName;
            }
            catch (Exception error)
            {
                var message = CaAdministration.Error(error);
                if (status != null) status.Text = message;
                else ((MainWindow)Application.Current.MainWindow).Notify(message);
                return null;
            }
        }

        internal static bool IsRowClick(DataGrid grid, MouseButtonEventArgs e) =>
            e.OriginalSource is DependencyObject source &&
            ItemsControl.ContainerFromElement(grid, source) is DataGridRow;

        public static void OnRowDoubleClick(DataGrid grid, Action action) =>
            grid.MouseDoubleClick += (sender, e) => { if (IsRowClick(grid, e)) action(); };

        internal static void SelectContextRow(DataGrid grid, DependencyObject source)
        {
            // Target the right-clicked row while retaining an existing multiselection.
            var row = source == null ? null : ItemsControl.ContainerFromElement(grid, source) as DataGridRow;
            if (row == null) { grid.UnselectAll(); return; }
            if (!row.IsSelected) { grid.UnselectAll(); row.IsSelected = true; }
            row.Focus();
        }

        public static ContextMenu RowMenu(DataGrid grid)
        {
            // Attach a context menu that selects the row under the right-click.
            var menu = new ContextMenu();
            grid.ContextMenu = menu;
            grid.PreviewMouseRightButtonDown += (sender, e) => SelectContextRow(grid, e.OriginalSource as DependencyObject);
            return menu;
        }

        public static bool FilterMenu(ContextMenu menu, Func<MenuItem, bool> applicable)
        {
            // Collapse actions that do not apply to the current view or selection.
            foreach (var item in menu.Items.OfType<MenuItem>())
            {
                var visible = applicable(item);
                item.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
                if (!visible) item.IsEnabled = false;
            }
            // Show separators only between visible groups of applicable actions.
            Separator pending = null;
            var hasItem = false;
            foreach (var element in menu.Items.OfType<UIElement>())
            {
                if (element is Separator separator)
                {
                    separator.Visibility = Visibility.Collapsed;
                    if (hasItem && pending == null) pending = separator;
                }
                else if (element.Visibility == Visibility.Visible)
                {
                    pending?.Visibility = Visibility.Visible;
                    pending = null;
                    hasItem = true;
                }
            }
            return hasItem;
        }

        public static MenuItem MenuItem(ItemsControl menu, string caption, string icon, string action,
            Action click, string gesture = "")
        {
            // Create a tagged glyph menu item and dispatch it only while enabled.
            var item = new MenuItem { Header = caption, Tag = action, InputGestureText = gesture };
            Glyphs.SetIcon(item, icon);
            item.Click += (sender, e) => { if (item.IsEnabled) click(); };
            menu.Items.Add(item);
            return item;
        }

        public static void CopyText(string text)
        {
            // Copy nonempty text while reporting clipboard failures through the main window.
            if (string.IsNullOrEmpty(text)) return;
            try { Clipboard.SetText(text); }
            catch (Exception error) { ((MainWindow)Application.Current.MainWindow).Notify(CaAdministration.Error(error)); }
        }
    }

    internal sealed class FormDialog : WorkspacePage
    {
        private readonly List<TextBox> fields = new List<TextBox>();
        public string[] Values => fields.Select(input => input.Text).ToArray();

        public FormDialog(string title, string[] labels, string[] values, bool multiline = true)
        {
            // Build a scrollable form with consistent fields and acceptance controls.
            Title = Dialogs.Caption(title);
            var layout = new DockPanel { Margin = new Thickness(8) };
            var buttons = new WrapPanel { Margin = new Thickness(0, 8, 0, 0) };
            DockPanel.SetDock(buttons, Dock.Bottom);
            layout.Children.Add(buttons);
            var panel = new StackPanel();
            for (var i = 0; i < labels.Length; i++)
                fields.Add(Dialogs.Field(panel, labels[i], values[i], multiline && i == labels.Length - 1));
            layout.Children.Add(new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
            Dialogs.Button(buttons, "_Continue", () => DialogResult = true);
            Dialogs.Button(buttons, "_Cancel", Close);
            Content = layout;
            Loaded += (sender, e) => fields[0].Focus();
        }
    }

    internal sealed class RevokeDialog : WorkspacePage
    {
        private readonly ComboBox reason;
        private readonly TextBox effective;
        private static readonly int[] Codes = { 0, 1, 2, 3, 4, 5, 6, 8 };
        public int Reason => Codes[reason.SelectedIndex];
        public DateTime? Effective { get; private set; }

        public RevokeDialog()
        {
            // Collect a supported revocation reason for the selected certificates.
            Title = "Revoke Certificates";
            var panel = new StackPanel { Margin = new Thickness(8) };
            Dialogs.Note(panel, "Choose the revocation reason for the selected certificates.");
            reason = new ComboBox
            {
                ItemsSource = new[]
                {
                    "0 · Unspecified", "1 · Key Compromise", "2 · CA Compromise", "3 · Affiliation Changed",
                    "4 · Superseded", "5 · Cessation Of Operation", "6 · Certificate Hold", "8 · Remove From CRL"
                },
                SelectedIndex = 0, Width = 320, HorizontalAlignment = HorizontalAlignment.Left
            };

            // Provide an optional effective time in the selected zone with inline validation feedback.
            panel.Children.Add(reason);
            effective = Dialogs.Field(panel, "Effective Time (UTC)", width: 250, dateTime: true);
            TimeDisplay.Input(this, effective);
            Dialogs.Note(panel, "Use yyyy-MM-dd HH:mm:ss, or leave empty for immediately. " +
                "Only certificate hold can be reversed. Publish a CRL after changing revocation state.");
            var error = new TextBlock { TextWrapping = TextWrapping.Wrap };
            panel.Children.Add(error);
            var buttons = new WrapPanel { Margin = new Thickness(0, 8, 0, 0) };
            panel.Children.Add(buttons);
            Dialogs.Button(buttons, "_Continue", () =>
            {
                // Accept immediate revocation or convert an explicitly formatted time to UTC.
                if (effective.Text.Trim().Length == 0) { Effective = null; DialogResult = true; return; }
                try { Effective = TimeDisplay.Parse(effective.Text, format: "yyyy-MM-dd HH:mm:ss"); }
                catch (Exception exception) when (exception is FormatException or ArgumentException)
                {
                    error.Text = "Enter a valid " + TimeDisplay.Current.Zone.ToLowerInvariant() +
                        " time as yyyy-MM-dd HH:mm:ss.";
                    return;
                }
                DialogResult = true;
            });
            Dialogs.Button(buttons, "_Cancel", Close);
            Content = panel;
        }
    }

    internal sealed class DetailsWindow : WorkspacePage
    {
        public DetailsWindow(byte[] encoded) : this(0, Describe(encoded)) { }

        internal static CertificateDetails Describe(byte[] encoded, OidNames names = null)
        {
            // Describe the certificate identity, keys, validity, and resolved identifiers.
            names ??= OidNames.Windows;
            using (var certificate = new X509Certificate2(encoded))
            {
                var detail = new CertificateDetails { Certificate = encoded, Oids = names };
                var metadata = CertificateUtilities.Describe(certificate, names);
                foreach (var field in new[]
                {
                    new[] { "Subject", metadata.Subject }, new[] { "Issuer", metadata.Issuer },
                    new[] { "Version", certificate.Version.ToString() }, new[] { "Serial Number", metadata.SerialNumber },
                    new[] { "SHA-1 Thumbprint", metadata.Thumbprint }, new[] { "SHA-256", metadata.Sha256 },
                    new[] { "Public Key", metadata.Algorithm + " · " + metadata.KeyBits + " Bits" },
                    new[] { "Public Key (Base64)", Convert.ToBase64String(certificate.GetPublicKey()) },
                    new[] { "Signature Algorithm", names.Describe(certificate.SignatureAlgorithm.Value, 4) },
                    new[] { "Certificate Authority", metadata.IsCa.ToString() },
                    new[] { "Subject Alternative Names", metadata.AlternativeNames },
                    new[] { "Enhanced Key Usages", metadata.Purposes },
                    new[] { "Certificate Template", metadata.Template }, new[] { "OID Resolution", names.Status },
                    new[] { "Certificate Object Identifiers", names.Identifiers(encoded) }
                }) detail.Values.Add(new DetailValue { Name = field[0], Value = field[1] });
                detail.Values.Insert(6, new DetailValue { Name = "Valid From (UTC)", Time = metadata.NotBefore });
                detail.Values.Insert(7, new DetailValue { Name = "Expires (UTC)", Time = metadata.NotAfter });

                // Keep both readable extension values and their original DER encodings.
                foreach (var extension in certificate.Extensions.Cast<X509Extension>())
                {
                    var name = Dialogs.Caption(names.Name(extension.Oid.Value, 6)) + " · " + extension.Oid.Value;
                    if (extension.Critical) name += " · Critical";
                    detail.Values.Add(new DetailValue { Name = name,
                        Report = new TimeReport().Append(() => names.FormatExtension(extension)) });
                    detail.Values.Add(new DetailValue { Name = name + " · DER (Base64)",
                        Value = Convert.ToBase64String(extension.RawData) });
                }
                return detail;
            }
        }

        public DetailsWindow(int requestId, CertificateDetails detail)
        {
            // Identify the request and its CA above certificate-specific actions.
            Title = requestId == 0 ? "Certificate Details" : "Request " + requestId;
            if (!string.IsNullOrEmpty(detail.Configuration)) Title += " — " + detail.Configuration;
            var layout = new DockPanel { Margin = new Thickness(8) };
            var buttons = new WrapPanel();
            DockPanel.SetDock(buttons, Dock.Top);
            layout.Children.Add(buttons);

            // Enable export, revocation checking, and native viewing when certificate data exists.
            Dialogs.Button(buttons, "_Export Certificate", async () => await Dialogs.ExportCertificate(this,
                detail.Certificate, requestId == 0 ? "certificate.cer" : requestId + ".cer"))
                .IsEnabled = detail.Certificate != null;
            Dialogs.Button(buttons, "Certificate / CRL Chec_k", () =>
                new ValidationWindow(detail.Certificate, Title, detail.Oids) { Owner = this }.Show())
                .IsEnabled = detail.Certificate != null;
            Dialogs.Button(buttons, "Open In _Windows Certificate Viewer", () =>
                Dialogs.WindowsCertificate(this, detail.Certificate)).IsEnabled = detail.Certificate != null;

            // Provide a separate wrapping preview for the selected property value.
            var value = Dialogs.OutputBox(110, new Thickness(0, 6, 0, 0));
            DockPanel.SetDock(value, Dock.Bottom);
            layout.Children.Add(value);

            // Use wrapping cells and variable row heights to prevent clipped detail values.
            var cells = new Style(typeof(DataGridCell), (Style)Application.Current.FindResource(typeof(DataGridCell)));
            cells.Setters.Add(new Setter(Control.VerticalContentAlignmentProperty, VerticalAlignment.Top));
            cells.Setters.Add(new Setter(Control.PaddingProperty, new Thickness(6, 3, 6, 3)));
            var text = new Style(typeof(TextBlock), DataGridTextColumn.DefaultElementStyle);
            text.Setters.Add(new Setter(TextBlock.TextWrappingProperty, TextWrapping.Wrap));
            var grid = new DataGrid
            {
                ItemsSource = detail.Values, SelectionMode = DataGridSelectionMode.Single,
                RowHeight = double.NaN, MinRowHeight = 24, CellStyle = cells, ColumnHeaderHeight = double.NaN,
                ColumnHeaderStyle = (Style)Application.Current.FindResource("DetailsColumnHeaderStyle")
            };

            // Configure property and value columns with pixel scrolling for expanded rows.
            VirtualizingPanel.SetScrollUnit(grid, ScrollUnit.Pixel);
            grid.Columns.Add(new DataGridTextColumn { Header = "Property / Attribute / Extension",
                Binding = new Binding("Name"), ElementStyle = text, Width = 270 });
            grid.Columns.Add(new DataGridTextColumn { Header = "Value", Binding = new Binding("Value"),
                ElementStyle = text, Width = new DataGridLength(1, DataGridLengthUnitType.Star), MinWidth = 100 });

            // Connect certificate menus, sorting feedback, and selected-value preview updates.
            Dialogs.CertificateMenu(grid, () => detail.Certificate);
            Dialogs.CertificateMenu(value, () => detail.Certificate);
            foreach (var target in new FrameworkElement[] { grid, value })
                Dialogs.ComparisonMenu(target, () => ComparisonSource.Encoded(detail.Request, Title + " · CSR"),
                    () => detail.Request != null, artifact: "CSR ");
            BusyCursor.OnSorting(grid);
            grid.SelectionChanged += (sender, e) => value.Text = (grid.SelectedItem as DetailValue)?.Value ?? "";
            TimeChanged += previousUtc =>
            {
                grid.Items.Refresh();
                value.Text = (grid.SelectedItem as DetailValue)?.Value ?? "";
            };
            layout.Children.Add(grid);
            Content = layout;
        }
    }
}
