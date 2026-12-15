//
// Copyright (c) Bryan Berns.
// Licensed under GPLv3. See LICENSE.md.
//

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Media;

namespace Certitude
{
    public partial class MainWindow
    {
        private BrowserWorkspace savedWorkspace = new BrowserWorkspace();
        private bool workspaceWritable = true;
        private bool autoAuthorityColumn = true;
        private int? expiryDays;
        private List<BrowserColumn> defaultColumns;

        private void InitializeWorkspace()
        {
            // Preserve the initial column defaults and leave unreadable settings untouched.
            defaultColumns = CaptureColumns();
            try { savedWorkspace = BrowserWorkspace.Load(BrowserWorkspace.DefaultPath); }
            catch (Exception error)
            {
                workspaceWritable = false;
                WorkspaceWarning("Workspace settings could not be loaded; the original file will not be changed. " +
                    CaAdministration.Error(error));
            }
            // Restore saved controls before falling back to automatic local-CA selection.
            NetworkAccess.Current = NetworkAccess.Parse(savedWorkspace.NetworkProxy);
            TimeDisplay.Current.UseUtc = savedWorkspace.UseUtc;
            UtcToggle.IsChecked = savedWorkspace.UseUtc;
            var cells = (Style)FindResource("BrowserCellText");
            foreach (var column in Certificates.Columns.OfType<DataGridTextColumn>())
            {
                column.ElementStyle = cells;
                if (column.SortMemberPath is not (nameof(CertificateRow.NotBefore) or nameof(CertificateRow.NotAfter)))
                    continue;
                TimeDisplay.Label(column, DataGridColumn.HeaderProperty, Convert.ToString(column.Header));
                column.Binding = TimeDisplay.Binding(column.SortMemberPath, "yyyy-MM-dd HH:mm");
            }
            TimeDisplay.Label(SearchHint, TextBlock.TextProperty, "Live Filtering · Time Zone: UTC");
            TimeDisplay.Label(ExpiresFrom, ToolTipProperty, "UTC Date / Time: yyyy-MM-dd [HH:mm:ss [offset]]");
            TimeDisplay.Label(ExpiresBefore, ToolTipProperty, "UTC Date / Time: yyyy-MM-dd [HH:mm:ss [offset]]");
            configurations = savedWorkspace.Authorities.ToArray();
            RestoreViewControls(savedWorkspace.Current);
            if (ConfigurationBox.Text.Length == 0)
            {
                try { ConfigurationBox.Text = CertificateStore.LocalConfiguration(); }
                catch (Exception error) { Record(CaAdministration.Error(error)); }
            }
            ReloadSavedViews();
        }

        private void WorkspaceWarning(string message)
        {
            // Keep persistence failures visible independently of transient operation messages.
            WorkspaceNotice.Text = message;
            WorkspaceNotice.Visibility = string.IsNullOrEmpty(message) ? Visibility.Collapsed : Visibility.Visible;
        }

        private List<BrowserColumn> CaptureColumns() => Certificates.Columns.Select(column => new BrowserColumn
        {
            Key = column.SortMemberPath, Order = column.DisplayIndex,
            Width = Math.Max(24, Math.Min(4000, column.Width.IsAbsolute ? column.Width.Value : column.ActualWidth)),
            Visible = column.Visibility == Visibility.Visible
        }).ToList();

        private void RestoreColumns(IEnumerable<BrowserColumn> columns)
        {
            // Match columns by stable field identity and retain defaults for omitted entries.
            var layout = columns.ToDictionary(column => column.Key, StringComparer.Ordinal);
            foreach (var column in Certificates.Columns)
            {
                var value = layout.TryGetValue(column.SortMemberPath, out var saved) ? saved :
                    defaultColumns.Single(item => item.Key == column.SortMemberPath);
                column.Width = new DataGridLength(value.Width);
                column.Visibility = value.Visible ? Visibility.Visible : Visibility.Collapsed;
            }
            // Apply the complete display order after restoring sizes and visibility.
            var ordered = Certificates.Columns.OrderBy(column => layout.TryGetValue(column.SortMemberPath, out var value) ?
                value.Order : defaultColumns.Single(item => item.Key == column.SortMemberPath).Order).ToArray();
            for (var index = 0; index < ordered.Length; index++) ordered[index].DisplayIndex = index;
        }

        private BrowserView CaptureView() => new BrowserView
        {
            Configuration = store?.Configuration ?? savedWorkspace.Current.Configuration,
            Filter = query, ExpiryDays = expiryDays, SortField = sortField, SortDirection = sortDirection,
            AutoAuthorityColumn = autoAuthorityColumn, Columns = CaptureColumns()
        };

        private bool PersistWorkspace()
        {
            // Retain the last successful query when the current controls contain unapplied edits.
            if (!workspaceWritable) return false;
            try
            {
                if (query != null && !filtersDirty) savedWorkspace.Current = CaptureView();
                else
                {
                    savedWorkspace.Current.Columns = CaptureColumns();
                    savedWorkspace.Current.AutoAuthorityColumn = autoAuthorityColumn;
                }
                savedWorkspace.UseUtc = TimeDisplay.Current.UseUtc;
                savedWorkspace.Authorities = CaDirectory.Configurations(configurations).ToList();
                savedWorkspace.Save(BrowserWorkspace.DefaultPath);
                WorkspaceWarning("");
                return true;
            }
            catch (Exception error)
            {
                WorkspaceWarning("Workspace settings could not be saved: " + CaAdministration.Error(error));
                return false;
            }
        }

        private void UpdateRelativeExpiry(DateTime? utcNow = null)
        {
            // Advance rolling UTC boundaries without scheduling recursive filter refreshes.
            if (!expiryDays.HasValue) return;
            WithoutFiltering(() =>
            {
                var now = utcNow ?? DateTime.UtcNow;
                ExpiresFrom.Text = expiryDays > 0 ? TimeDisplay.Entry(now) : "";
                ExpiresBefore.Text = TimeDisplay.Entry(now.AddDays(expiryDays.Value));
            });
        }

        private void RestoreViewControls(BrowserView view)
        {
            // Validate once and suppress live filtering while replacing the browser controls.
            view.Validate(named: false);
            var filter = view.Query(DateTime.UtcNow);
            WithoutFiltering(() =>
            {
                filterTimer.Stop();
                ConfigurationBox.Text = ConfigurationCaption(view.Configuration);
                // Restore the category, search and date controls using their persisted identities.
                Views.SelectedItem = Views.Items.Cast<ListBoxItem>().Single(item =>
                    Convert.ToString(item.Tag) == Convert.ToString(filter.Disposition, CultureInfo.InvariantCulture));
                RestoreSearchFields(filter.Fields);
                SearchBox.Text = filter.Value;
                MatchMode.SelectedIndex = (int)filter.Match;
                ExpiresFrom.Text = TimeDisplay.Entry(filter.ExpiresFrom);
                ExpiresBefore.Text = TimeDisplay.Entry(filter.ExpiresBefore);
                PageSize.SelectedItem = PageSize.Items.Cast<ComboBoxItem>().Single(item =>
                    Convert.ToString(item.Content) == filter.PageSize.ToString(CultureInfo.InvariantCulture));
                // Restore the rolling preset separately from the dates calculated for this session.
                expiryDays = view.ExpiryDays;
                ExpiryPresets.SelectedIndex = 0;
                if (expiryDays.HasValue)
                    ExpiryPresets.SelectedItem = ExpiryPresets.Items.Cast<ComboBoxItem>().Single(item =>
                        Convert.ToString(item.Tag) == expiryDays.Value.ToString(CultureInfo.InvariantCulture));
                // Restore query-wide sorting and column layout before any CA lookup starts.
                sortField = view.SortField;
                sortDirection = view.SortDirection;
                autoAuthorityColumn = view.AutoAuthorityColumn;
                RestoreColumns(view.Columns);
                if (autoAuthorityColumn) AuthorityColumn.Visibility = view.Configuration == CaDirectory.AllAuthorities ?
                    Visibility.Visible : Visibility.Collapsed;
                foreach (var column in Certificates.Columns)
                    column.SortDirection = column.SortMemberPath == sortField ? sortDirection :
                        (System.ComponentModel.ListSortDirection?)null;
                ViewTitle.Text = Convert.ToString(((ListBoxItem)Views.SelectedItem).Content);
            });
        }

        private static Button SidebarButton(string name, string toolTip, string icon)
        {
            var button = new Button { Content = name.Replace("_", "__"), ToolTip = toolTip };
            System.Windows.Automation.AutomationProperties.SetName(button, name);
            Glyphs.SetIcon(button, icon);
            return button;
        }

        private void ReloadSavedViews(string selectedName = null)
        {
            // Keep the selected saved view while rebuilding its ordered list and pinned shortcuts.
            selectedName ??= (SavedViewsBox.SelectedItem as BrowserView)?.Name;
            var views = savedWorkspace.Views.OrderBy(view => view.Name, StringComparer.OrdinalIgnoreCase).ToArray();
            SavedViewsBox.ItemsSource = views;
            SavedViewsBox.SelectedItem = views.FirstOrDefault(view => view.Name == selectedName);
            PinnedViewsPanel.Children.Clear();
            foreach (var view in views.Where(view => view.Pinned))
            {
                var button = SidebarButton(view.Name, view.Name + Environment.NewLine + view.Configuration,
                    Glyphs.List);
                button.Click += async (sender, args) => await OpenSavedView(view);
                // Expose view management directly on each pinned shortcut.
                var menu = new ContextMenu();
                Dialogs.MenuItem(menu, "_Open", Glyphs.Open, "Open", async () => await OpenSavedView(view));
                Dialogs.MenuItem(menu, "_Rename...", Glyphs.Edit, "Rename", async () => await RenameSavedView(view));
                Dialogs.MenuItem(menu, "_Unpin", Glyphs.List, "Unpin", () => ToggleViewPin(view));
                Dialogs.MenuItem(menu, "_Delete...", Glyphs.Delete, "Delete", async () => await DeleteSavedView(view));
                button.ContextMenu = menu;
                PinnedViewsPanel.Children.Add(button);
            }
            PinnedViewsLabel.Visibility = PinnedViewsPanel.Children.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
            UpdateSavedViewControls();
        }

        private void UpdateSavedViewControls()
        {
            // Prevent view changes while a CA query or protected operation owns the browser.
            var ready = !busy && queryLoads == 0 && !discovering;
            OpenViewButton.IsEnabled = ready && SavedViewsBox.SelectedItem != null;
            SaveViewButton.IsEnabled = ready && workspaceWritable && query != null && !filtersDirty;
            SavedViewsBox.IsEnabled = ManageViewsButton.IsEnabled = ready;
            PinnedViewsPanel.IsEnabled = ready;
        }

        private void SavedViewSelected(object sender, SelectionChangedEventArgs e)
        {
            if (IsLoaded) UpdateSavedViewControls();
        }

        private async void OpenViewClick(object sender, RoutedEventArgs e)
        {
            if (SavedViewsBox.SelectedItem is BrowserView view) await OpenSavedView(view);
        }

        private async Task OpenSavedView(BrowserView view)
        {
            // Respect workspace navigation guards before switching the target and applied filters.
            if (busy || queryLoads > 0 || discovering || !ReturnToBrowser()) return;
            try
            {
                RestoreViewControls(view);
                SavedViewsBox.SelectedItem = view;
                await Connect();
            }
            catch (Exception error) { ShowError(error); }
        }

        private async void SaveViewClick(object sender, RoutedEventArgs e)
        {
            // Capture the applied view before asking for a name or confirmation to replace it.
            if (!workspaceWritable || busy || queryLoads > 0 || filtersDirty || query == null) return;
            try
            {
                var view = CaptureView();
                var name = await Dialogs.Prompt(this, "Save View", "View Name", (SavedViewsBox.SelectedItem as BrowserView)?.Name ?? "");
                if (name == null) return;
                // Enforce case-insensitive names and preserve the pin state when replacing a view.
                view.Name = name;
                view.Validate(named: true);
                var existing = savedWorkspace.Views.FirstOrDefault(value =>
                    value.Name.Equals(view.Name, StringComparison.OrdinalIgnoreCase));
                if (existing != null && !await Dialogs.Confirm(this, "Replace Saved View", "Replace '" + existing.Name +
                    "' with the current CA, filters, sorting and column layout?")) return;
                view.Pinned = existing?.Pinned ?? true;
                savedWorkspace.PutView(view, existing != null);
                ReloadSavedViews(view.Name);
                if (PersistWorkspace()) Record("Saved view: " + view.Name);
            }
            catch (Exception error) { ShowError(error); }
        }

        private async Task RenameSavedView(BrowserView view)
        {
            // Validate the proposed name without altering the existing view on cancellation or error.
            if (!workspaceWritable || !savedWorkspace.Views.Contains(view)) return;
            try
            {
                var name = await Dialogs.Prompt(this, "Rename Saved View", "View Name", view.Name);
                if (name == null || !savedWorkspace.Views.Contains(view)) return;
                var renamed = view.Copy();
                renamed.Name = name;
                renamed.Validate(named: true);
                if (savedWorkspace.Views.Any(value => value != view &&
                    value.Name.Equals(renamed.Name, StringComparison.OrdinalIgnoreCase)))
                    throw new ArgumentException("A view with that name already exists.");
                view.Name = renamed.Name;
                ReloadSavedViews(view.Name);
                PersistWorkspace();
            }
            catch (Exception error) { ShowError(error); }
        }

        private void ToggleViewPin(BrowserView view)
        {
            // Keep pinned shortcuts and the persisted view list in sync.
            if (!workspaceWritable || !savedWorkspace.Views.Contains(view)) return;
            view.Pinned = !view.Pinned;
            ReloadSavedViews(view.Name);
            PersistWorkspace();
        }

        private async Task DeleteSavedView(BrowserView view)
        {
            // Remove only the named view after confirmation; CA data remains unchanged.
            if (!workspaceWritable || !savedWorkspace.Views.Contains(view)) return;
            if (!await Dialogs.Confirm(this, "Delete Saved View", "Delete '" + view.Name +
                "'? Certificates and certificate authorities are not changed.")) return;
            savedWorkspace.Views.Remove(view);
            ReloadSavedViews();
            PersistWorkspace();
        }

        private void ManageViewsClick(object sender, RoutedEventArgs e)
        {
            // Host saved-view and connection management in the existing inline workspace.
            if (busy || queryLoads > 0 || discovering || !ReturnToBrowser()) return;
            var manager = new WorkspacePage { Title = "Saved Views And Connections" };
            var tabs = new TabControl();
            var viewsPanel = new DockPanel { Margin = new Thickness(8) };
            var actions = new WrapPanel();
            DockPanel.SetDock(actions, Dock.Bottom);
            viewsPanel.Children.Add(actions);

            // List saved view identities and pin state without making the grid itself editable.
            var grid = new DataGrid { SelectionMode = DataGridSelectionMode.Single };
            grid.Columns.Add(new DataGridTextColumn { Header = "View", Binding = new Binding(nameof(BrowserView.Name)),
                Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
            grid.Columns.Add(new DataGridCheckBoxColumn { Header = "Pinned",
                Binding = new Binding(nameof(BrowserView.Pinned)), Width = 64 });
            grid.Columns.Add(new DataGridTextColumn { Header = "Certificate Authority",
                Binding = new Binding(nameof(BrowserView.Configuration)),
                Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
            void Reload() => grid.ItemsSource = savedWorkspace.Views.OrderBy(view => view.Name,
                StringComparer.OrdinalIgnoreCase).ToArray();
            // Rebuild the manager inventory after each accepted view change.
            Dialogs.Button(actions, "_Open", async () =>
            {
                if (grid.SelectedItem is BrowserView view) await OpenSavedView(view);
            });
            var rename = Dialogs.Button(actions, "_Rename...", async () =>
            {
                if (grid.SelectedItem is BrowserView view) { await RenameSavedView(view); Reload(); }
            });
            var pin = Dialogs.Button(actions, "_Pin / Unpin", () =>
            {
                if (grid.SelectedItem is BrowserView view) { ToggleViewPin(view); Reload(); }
            });
            var delete = Dialogs.Button(actions, "_Delete...", async () =>
            {
                if (grid.SelectedItem is BrowserView view) { await DeleteSavedView(view); Reload(); }
            });
            rename.IsEnabled = pin.IsEnabled = delete.IsEnabled = workspaceWritable;
            Reload();
            viewsPanel.Children.Add(grid);
            tabs.Items.Add(new TabItem { Header = "Saved Views", Content = viewsPanel });
            // Forgetting a remembered connection does not change the active connection or saved views.
            var connectionsPanel = new DockPanel { Margin = new Thickness(8) };
            var connectionActions = new WrapPanel();
            DockPanel.SetDock(connectionActions, Dock.Bottom);
            connectionsPanel.Children.Add(connectionActions);
            var connections = new ListBox { ItemsSource = configurations.ToArray() };
            var forget = Dialogs.Button(connectionActions, "_Forget Connection", async () =>
            {
                if (connections.SelectedItem is not string configuration || !workspaceWritable) return;
                if (!await Dialogs.Confirm(this, "Forget Connection", configuration +
                    "\r\n\r\nRemove this remembered connection? Directory discovery may find it again. " +
                    "Saved views and the current connection are unchanged.")) return;
                configurations = configurations.Where(value => value != configuration).ToArray();
                UpdateAuthorities(Array.Empty<string>());
                connections.ItemsSource = configurations.ToArray();
                PersistWorkspace();
            });
            forget.IsEnabled = workspaceWritable;
            connectionsPanel.Children.Add(connections);
            tabs.Items.Add(new TabItem { Header = "Connections", Content = connectionsPanel });
            // Keep a dismissed publication reminder discoverable in the workspace preferences.
            var preferences = new StackPanel { Margin = new Thickness(8) };
            var publicationPrompt = new CheckBox
            {
                Content = "Offer CRL _Publication After Revocation Or Hold Release",
                IsChecked = savedWorkspace.PromptForCrlPublication, IsEnabled = workspaceWritable
            };
            publicationPrompt.Click += (sender, args) =>
            {
                savedWorkspace.PromptForCrlPublication = publicationPrompt.IsChecked == true;
                PersistWorkspace();
            };
            preferences.Children.Add(publicationPrompt);
            Dialogs.Button(preferences, "Network Pro_xy…", OpenNetworkProxy).HorizontalAlignment =
                HorizontalAlignment.Left;
            tabs.Items.Add(new TabItem { Header = "Preferences", Content = preferences });
            manager.Content = tabs;
            Navigate(manager);
        }

        private void OpenNetworkProxy()
        {
            // Edit the shared routing policy independently of the current CA or saved view.
            var page = new WorkspacePage { Title = "Network Proxy" };
            var form = new StackPanel { Margin = new Thickness(8) };
            var current = NetworkAccess.Current;
            var mode = new ComboBox { HorizontalAlignment = HorizontalAlignment.Left, MinWidth = 200,
                ItemsSource = new[] { "Windows Proxy Settings", "Direct Connection", "Manual HTTP Proxy" },
                SelectedIndex = current.Setting == NetworkAccess.SystemProxy ? 0 : current.Address == null ? 1 : 2 };
            var label = Glyphs.Label("Connection _Mode");
            label.Target = mode;
            System.Windows.Automation.AutomationProperties.SetLabeledBy(mode, label);
            form.Children.Add(label);
            form.Children.Add(mode);
            var manual = new StackPanel();
            form.Children.Add(manual);
            var address = Dialogs.Field(manual, "Proxy _Address", current.Address?.AbsoluteUri ?? "");
            address.ToolTip = "http://proxy.example.com:8080";
            var status = new TextBlock { TextWrapping = TextWrapping.Wrap };
            void ShowAddress()
            {
                manual.Visibility = mode.SelectedIndex == 2 ? Visibility.Visible : Visibility.Collapsed;
                if (workspaceWritable) status.Text = "";
            }
            mode.SelectionChanged += (sender, args) => ShowAddress();
            address.TextChanged += (sender, args) => { if (workspaceWritable) status.Text = ""; };
            ShowAddress();
            Dialogs.Note(form, "SCEP and HTTP(S) CRL downloads follow this setting. Loopback connections stay local. " +
                "TLS endpoint checks connect directly unless you select a manual proxy that allows anonymous CONNECT. " +
                "Windows controls certificate-chain and revocation lookups.");

            // Publish a new policy only after the workspace has saved it successfully.
            var actions = new WrapPanel();
            form.Children.Add(actions);
            var save = Dialogs.Button(actions, "_Save", () =>
            {
                try
                {
                    var policy = NetworkAccess.Parse(mode.SelectedIndex switch
                    {
                        0 => NetworkAccess.SystemProxy, 1 => NetworkAccess.Direct, _ => address.Text.Trim()
                    }, manual: mode.SelectedIndex == 2);
                    savedWorkspace.NetworkProxy = policy.Setting;
                    if (!PersistWorkspace())
                    {
                        savedWorkspace.NetworkProxy = current.Setting;
                        status.Text = WorkspaceNotice.Text;
                        return;
                    }
                    NetworkAccess.Current = policy;
                    Record("Network proxy saved.");
                    page.Close();
                }
                catch (ArgumentException error) { status.Text = error.Message; }
            });
            save.IsEnabled = workspaceWritable;
            if (!workspaceWritable) status.Text = WorkspaceNotice.Text;
            Dialogs.Button(actions, "_Cancel", page.Close);
            form.Children.Add(status);
            page.Content = new ScrollViewer { Content = form, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
            page.Show();
        }

        private async Task OfferCrlPublication(string[] affected)
        {
            // Offer publication only for CAs with confirmed revocation changes, preserving the operation report.
            var prompt = new WorkspacePage { Owner = this, Title = "Publish CRLs For Affected CAs" };
            var layout = new DockPanel { Margin = new Thickness(8) };
            var footer = new StackPanel();
            DockPanel.SetDock(footer, Dock.Bottom);
            layout.Children.Add(footer);
            var suppress = new CheckBox
            {
                Content = "_Don't Show This Message Again", IsEnabled = workspaceWritable,
                Margin = new Thickness(0, 8, 0, 8),
                ToolTip = "Change this later in Manage Saved Views And Connections / Preferences."
            };
            footer.Children.Add(suppress);
            var actions = new WrapPanel();
            footer.Children.Add(actions);
            Dialogs.Button(actions, "_Review Publication…", () => prompt.DialogResult = true);
            Dialogs.Button(actions, "_Not Now", prompt.Close);
            var message = Dialogs.OutputBox();
            message.Text = "Revocation changes completed on these CAs:\r\n\r\n" + string.Join("\r\n", affected) +
                "\r\n\r\nPublish CRLs to distribute the changes. Review publication lets you choose base or " +
                "delta CRLs and confirm these targets before publishing.";
            layout.Children.Add(message);
            prompt.Content = layout;
            var publish = await prompt.ShowAsync() == true;
            if (suppress.IsChecked == true)
            {
                savedWorkspace.PromptForCrlPublication = false;
                PersistWorkspace();
            }
            if (!publish) return;

            // Open the existing publication form with the affected targets captured independently of the browser.
            var targets = affected.Select(config => new CertificateStore(config)).ToArray();
            CertificateStore publicationStore = targets.Length == 1 ? targets[0] : new AllCertificateStore(targets);
            new AdministrationWindow(publicationStore, Record, true) { Owner = this }.Show();
        }

        private static bool IsColumnHeader(DependencyObject source)
        {
            // Distinguish header descendants from row clicks without disturbing bulk selection.
            while (source != null)
            {
                if (source is DataGridColumnHeader) return true;
                source = source is Visual ? VisualTreeHelper.GetParent(source) : LogicalTreeHelper.GetParent(source);
            }
            return false;
        }

        private void InitializeColumnMenu()
        {
            // Give headers their own column menu while retaining the row-action context menu.
            var menu = new ContextMenu();
            menu.Opened += (sender, args) => FillColumnMenu(menu.Items);
            var style = new Style(typeof(DataGridColumnHeader), (Style)FindResource("DetailsColumnHeaderStyle"));
            style.Setters.Add(new Setter(ContextMenuProperty, menu));
            Certificates.ColumnHeaderStyle = style;
            // Persist user-driven layout changes but ignore programmatic restoration events.
            Certificates.ColumnReordered += (sender, args) =>
            {
                if (!restoringView) PersistWorkspace();
            };
            Certificates.AddHandler(Thumb.DragCompletedEvent, new DragCompletedEventHandler((sender, args) =>
            {
                if (!restoringView && IsColumnHeader(args.OriginalSource as DependencyObject)) PersistWorkspace();
            }), true);
        }

        private void SetColumnVisibility(string key, bool visible)
        {
            // Keep at least one column visible and retain an explicit authority-column preference.
            var column = Certificates.Columns.Single(value => value.SortMemberPath == key);
            if (!visible && column.Visibility == Visibility.Visible &&
                Certificates.Columns.Count(value => value.Visibility == Visibility.Visible) == 1) return;
            column.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
            if (key == nameof(CertificateRow.Configuration)) autoAuthorityColumn = false;
            PersistWorkspace();
        }

        private void FillColumnMenu(ItemCollection items)
        {
            // Rebuild checked state when opening either the header menu or row submenu.
            items.Clear();
            void UpdateChecks()
            {
                var visible = Certificates.Columns.Count(column => column.Visibility == Visibility.Visible);
                foreach (var item in items.OfType<MenuItem>().Where(item => item.Tag is DataGridColumn))
                {
                    var column = (DataGridColumn)item.Tag;
                    item.IsChecked = column.Visibility == Visibility.Visible;
                    item.IsEnabled = !busy && workspace.Count == 0 && (!item.IsChecked || visible > 1);
                }
            }
            foreach (var column in Certificates.Columns.OrderBy(value => value.DisplayIndex))
            {
                // Keep toggles open and immediately reflect the last-visible-column guard.
                var item = new MenuItem
                {
                    Header = column.Header, Tag = column, IsCheckable = true, StaysOpenOnClick = true,
                    IsChecked = column.Visibility == Visibility.Visible
                };
                item.Click += (sender, args) =>
                {
                    if (!busy && workspace.Count == 0) SetColumnVisibility(column.SortMemberPath, item.IsChecked);
                    UpdateChecks();
                };
                items.Add(item);
            }
            items.Add(new Separator());
            // Reset visibility, widths and order together, including automatic CA-column behavior.
            var reset = new MenuItem { Header = "_Reset Column Layout", IsEnabled = !busy && workspace.Count == 0 };
            Glyphs.SetIcon(reset, Glyphs.Refresh);
            reset.Click += (sender, args) =>
            {
                autoAuthorityColumn = true;
                RestoreColumns(defaultColumns);
                UpdateControls();
                PersistWorkspace();
            };
            items.Add(reset);
            UpdateChecks();
        }

        private void LaunchNativeConsole(bool templates)
        {
            // Report missing management tools without attempting installation or forced elevation.
            try
            {
                var system = Environment.SystemDirectory;
                var console = Path.Combine(system, templates ? "certtmpl.msc" : "certsrv.msc");
                var executable = Path.Combine(system, "mmc.exe");
                if (!File.Exists(executable) || !File.Exists(console))
                    throw new FileNotFoundException("The native " + (templates ? "Certificate Templates" :
                        "Certification Authority") + " console is not installed. Enable the Windows AD CS management tools.");

                // Use fixed Windows paths and console names, with no user-controlled command arguments.
                using var process = Process.Start(new ProcessStartInfo(executable, "\"" + console + "\"")
                {
                    WorkingDirectory = system, UseShellExecute = true
                });
                Record("Opened native " + (templates ? "Certificate Templates" : "Certification Authority") +
                    " MMC. Its target is managed independently of Certitude.");
            }
            catch (Exception error) { ShowError(error); }
        }

        private void NativeCaClick(object sender, RoutedEventArgs e) => LaunchNativeConsole(false);

        private void NativeTemplatesClick(object sender, RoutedEventArgs e) => LaunchNativeConsole(true);

        private void ReloadLinks()
        {
            // Rebuild the sidebar from the executable's configuration, retaining actionable load errors inline.
            LinksPanel.Children.Clear();
            LinksNotice.Visibility = Visibility.Collapsed;
            try
            {
                foreach (var link in ApplicationLinks.Read())
                {
                    var button = SidebarButton(link.Key, link.Value, Glyphs.Open);
                    button.Click += async (sender, args) =>
                    {
                        // Check folder availability away from the UI thread before invoking the Windows shell.
                        using var cursor = BusyCursor.Enter();
                        button.IsEnabled = false;
                        try
                        {
                            var target = await Task.Run(() =>
                            {
                                var uri = ApplicationLinks.ResolveTarget(link.Value);
                                if (uri.IsFile && !Directory.Exists(uri.LocalPath))
                                    throw new DirectoryNotFoundException(
                                        "The linked folder is unavailable: " + uri.LocalPath);
                                return uri.IsFile ? uri.LocalPath : uri.AbsoluteUri;
                            });
                            using var process = Process.Start(new ProcessStartInfo(target) { UseShellExecute = true });
                        }
                        catch (Exception error) { ShowError(error); }
                        finally { button.IsEnabled = true; }
                    };
                    LinksPanel.Children.Add(button);
                }
            }
            catch (Exception error)
            {
                LinksNotice.Text = "Could Not Load Links: " + CaAdministration.Error(error);
                LinksNotice.Visibility = Visibility.Visible;
            }
        }

        private void AddLinkClick(object sender, RoutedEventArgs e)
        {
            // Collect a named website or folder in the existing workspace instead of opening a dialog.
            var page = new WorkspacePage { Title = "Add Link" };
            var panel = new StackPanel { Margin = new Thickness(8) };
            var name = Dialogs.Field(panel, "Button Name", width: 320);
            name.MaxLength = 80;
            var target = Dialogs.Field(panel, "URL Or Directory", width: 640);
            Dialogs.Note(panel, "Use an HTTP or HTTPS URL, a local folder, or a network share. " +
                "Environment variables are supported; relative folders start beside the application.");
            Dialogs.Note(panel, "Links are saved in " + Path.GetFileName(ApplicationLinks.ConfigPath) +
                " beside the executable. That file and its folder must be writable.");
            var status = new TextBlock { TextWrapping = TextWrapping.Wrap };
            panel.Children.Add(status);
            var buttons = new WrapPanel { Margin = new Thickness(0, 8, 0, 0) };
            panel.Children.Add(buttons);
            var saving = false;
            Dialogs.Button(buttons, "_Add Link", async () =>
            {
                // Keep entered values available for correction when validation or persistence fails.
                if (saving) return;
                using var cursor = BusyCursor.Enter();
                saving = true;
                panel.IsEnabled = false;
                var saved = false;
                try
                {
                    var caption = name.Text;
                    var destination = target.Text;
                    await Task.Run(() => ApplicationLinks.Add(caption, destination));
                    ReloadLinks();
                    saved = true;
                }
                catch (Exception error) { status.Text = "Could Not Save Link: " + CaAdministration.Error(error); }
                finally { saving = false; panel.IsEnabled = true; }
                if (saved) { page.Close(); Record("Link saved to " + ApplicationLinks.ConfigPath); }
            });

            // Reuse workspace navigation guards while a save is in progress.
            Dialogs.Button(buttons, "_Cancel", page.Close);
            page.Content = new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
            page.Closing += (sender, args) => args.Cancel = saving;
            page.Loaded += (sender, args) => name.Focus();
            Navigate(page);
        }
    }
}
