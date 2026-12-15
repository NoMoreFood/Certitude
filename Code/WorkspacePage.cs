//
// Copyright (c) Bryan Berns.
// Licensed under GPLv3. See LICENSE.md.
//

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;

namespace Certitude
{
    internal sealed class BusyCursor : IDisposable
    {
        private static readonly List<BusyCursor> active = new List<BusyCursor>();
        private static Cursor previous;
        private static bool captured;
        private readonly Action release;
        private int suspended;
        private bool disposed;

        private BusyCursor(Action release = null) { this.release = release; }

        public static BusyCursor Enter()
        {
            // Capture the original cursor only for the outermost operation, then register this busy scope.
            if (active.Count == 0) { previous = Mouse.OverrideCursor; captured = true; }
            var scope = new BusyCursor();
            active.Add(scope);
            Apply();
            return scope;
        }

        public static BusyCursor Suspend()
        {
            // Suspend the current operations while a prompt accepts input without hiding later nested work.
            var scopes = active.ToArray();
            foreach (var scope in scopes) scope.suspended++;
            Apply();
            return new BusyCursor(() =>
            {
                // Restore only the scopes suspended by this prompt when it closes.
                foreach (var scope in scopes) scope.suspended--;
                Apply();
            });
        }

        private static void Apply()
        {
            // Keep the busy cursor until the last unsuspended operation completes.
            if (!captured) return;
            Mouse.OverrideCursor = active.Any(scope => scope.suspended == 0) ? Cursors.AppStarting : previous;
            if (active.Count == 0) captured = false;
        }

        public static void OnSorting(DataGrid grid) => grid.Sorting += (sender, e) =>
        {
            // Keep sorting feedback visible until the dispatcher has processed the grid update.
            var scope = Enter();
            grid.Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.ContextIdle,
                new Action(scope.Dispose));
        };

        public void Dispose()
        {
            // Release this scope once and restore the cursor state of any remaining operations.
            if (disposed) return;
            disposed = true;
            if (release != null) release();
            else { active.Remove(this); Apply(); }
        }
    }

    internal class WorkspacePage : UserControl
    {
        private readonly TaskCompletionSource<bool?> completion =
            new TaskCompletionSource<bool?>(TaskCreationOptions.RunContinuationsAsynchronously);
        public string Title { get; set; }
        public DependencyObject Owner { get; set; }
        public event CancelEventHandler Closing;
        internal event Action Closed;
        internal event Action<bool> TimeChanged;
        internal void RefreshTimes(bool previousUtc) => TimeChanged?.Invoke(previousUtc);
        protected void OnFirstLoad(Func<Task> load)
        {
            // Detach before awaiting so navigation back to the page cannot start a second load.
            async void FirstLoad(object sender, RoutedEventArgs e) { Loaded -= FirstLoad; await load(); }
            Loaded += FirstLoad;
        }

        public async Task<bool?> ShowAsync()
        {
            // Await an inline page result while temporarily restoring the input cursor.
            using (BusyCursor.Suspend())
            {
                ((MainWindow)Application.Current.MainWindow).ShowPage(this);
                return await completion.Task;
            }
        }
        public void Show() => ((MainWindow)Application.Current.MainWindow).ShowPage(this);
        public bool? DialogResult { set => Close(value); }
        public void Close() => Close(null);
        private void Close(bool? result)
        {
            // Let pending work veto navigation before removing this page from the workspace.
            if (!CanClose()) return;
            ((MainWindow)Application.Current.MainWindow).ClosePage(this, result);
        }
        internal bool CanClose()
        {
            // Ask the page owner whether closing would interrupt an operation.
            var args = new CancelEventArgs();
            Closing?.Invoke(this, args);
            return !args.Cancel;
        }
        internal void Complete(bool? result)
        {
            if (completion.TrySetResult(result)) Closed?.Invoke();
        }
    }

    internal abstract class DirectoryPage(Action<string> log) : WorkspacePage
    {
        protected readonly DockPanel layout = new DockPanel { Margin = new Thickness(8) };
        protected readonly TextBox server = new TextBox { Width = 360, Margin = new Thickness(0, 0, 8, 4) };
        protected readonly TextBlock target = new TextBlock { TextWrapping = TextWrapping.Wrap };
        protected readonly TextBlock status = new TextBlock { TextWrapping = TextWrapping.Wrap };
        protected void Record(string message) => log?.Invoke(message);
        internal bool IsBusy
        {
            get;
            private set { field = value; layout.IsEnabled = !value; }
        }

        protected StackPanel DirectoryHeader(string note, Func<Task> connect)
        {
            // Keep directory discovery beside its input and make the forest-wide result scope explicit.
            var header = new StackPanel();
            DockPanel.SetDock(header, Dock.Top);
            layout.Children.Add(header);
            Dialogs.Note(header, note);
            var label = Glyphs.Label("Domain / Domain Controller (Blank = Automatic)");
            label.Target = server;
            header.Children.Add(label);
            var connection = new WrapPanel();
            connection.Children.Add(server);
            Dialogs.Button(connection, "_Load Directory", async () => await connect(), "PrimaryButton");
            header.Children.Add(connection);
            var scope = new TextBlock { Text = "Forest-Wide Results", FontSize = 11,
                Margin = new Thickness(0, 0, 0, 4) };
            scope.SetResourceReference(TextBlock.ForegroundProperty, "Muted");
            header.Children.Add(scope);
            header.Children.Add(target);
            server.KeyDown += async (sender, e) =>
            {
                if (e.Key != Key.Enter) return;
                e.Handled = true;
                await connect();
            };
            Closing += (sender, e) => e.Cancel = IsBusy;
            return header;
        }

        protected abstract void SelectionChanged();

        protected async Task Run(string message, Func<Task> action)
        {
            // Serialize directory work and restore interaction and selection on every exit.
            if (IsBusy) return;
            using var cursor = BusyCursor.Enter();
            IsBusy = true;
            status.Text = message;
            try { await action(); }
            catch (Exception error) { status.Text = CaAdministration.Error(error); }
            finally
            {
                IsBusy = false;
                SelectionChanged();
                Record(status.Text);
            }
        }
    }

    internal sealed class FilePicker : WorkspacePage
    {
        private readonly bool save, foldersOnly;
        private readonly TextBox folder = new TextBox { Width = 420, Margin = new Thickness(0, 0, 8, 4) };
        private readonly TextBox names = new TextBox();
        private readonly ComboBox formats = new ComboBox { Width = 240, Margin = new Thickness(0, 0, 8, 4) };
        private readonly DataGrid files = new DataGrid { SelectionMode = DataGridSelectionMode.Single };
        private readonly TextBlock status = new TextBlock { TextWrapping = TextWrapping.Wrap };
        private string[] patterns;
        private int generation;
        private bool initialized;
        private bool accepting;
        public string Filter { get; set; } = "All Files|*.*";
        public string FileName { get; set; } = "";
        public string[] FileNames { get; private set; } = Array.Empty<string>();
        public int FilterIndex { get; set; } = 1;
        public bool Multiselect { get; set; }
        public bool Overwrite { get; private set; }

        public static async Task<FilePicker> ChooseSave(DependencyObject owner, string fileName, string filter)
        {
            var picker = new FilePicker(true) { Owner = owner, FileName = fileName, Filter = filter };
            return await picker.ShowAsync() == true ? picker : null;
        }

        public FilePicker(bool save = false, bool foldersOnly = false)
        {
            // Share navigation and new folder creation across file and folder selections.
            this.save = save;
            this.foldersOnly = foldersOnly;
            Title = foldersOnly ? "Select Folder" : save ? "Save File" : "Open File";
            var panel = new DockPanel { Margin = new Thickness(8) };
            var header = new WrapPanel { Margin = new Thickness(0, 0, 0, 2) };
            DockPanel.SetDock(header, Dock.Top);
            panel.Children.Add(header);
            header.Children.Add(folder);

            // Invalidate both the visible selection and pending reads when the path is edited.
            string selection = null;
            folder.TextChanged += (sender, e) =>
            {
                generation++;
                if (!save && names.Text == selection) names.Clear();
                selection = null;
                files.ItemsSource = null;
                status.Text = "";
            };
            Dialogs.Button(header, "_Up", async () =>
            {
                try { await ReadFolder(Directory.GetParent(FolderPath(folder.Text))?.FullName ?? folder.Text); }
                catch (Exception error) { status.Text = CaAdministration.Error(error); }
            });
            Dialogs.Button(header, "_Go", async () => await ReadFolder(folder.Text));
            Dialogs.Button(header, "New _Folder", async () =>
            {
                // Create a user-named child folder and immediately navigate into it.
                var name = await Dialogs.Prompt(this, "New Folder", "Folder Name", "");
                if (name == null) return;
                try
                {
                    if (string.IsNullOrWhiteSpace(name) || name is "." or ".." ||
                        name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                        throw new ArgumentException("Enter a folder name without path separators or invalid characters.");
                    await ReadFolder(Directory.CreateDirectory(Path.Combine(FolderPath(folder.Text), name)).FullName);
                }
                catch (Exception error) { status.Text = CaAdministration.Error(error); }
            });
            folder.KeyDown += async (sender, e) =>
            {
                // Treat Enter in the path field as navigation without forwarding the key to the page.
                if (e.Key != Key.Enter) return;
                e.Handled = true;
                await ReadFolder(folder.Text);
            };

            // Keep filename entry, format selection, and completion actions below the file list.
            var footer = new StackPanel();
            DockPanel.SetDock(footer, Dock.Bottom);
            panel.Children.Add(footer);
            var choices = new WrapPanel { Margin = new Thickness(0, 6, 0, 0) };
            if (foldersOnly)
                Dialogs.Note(footer, "Select a folder or use the current path. Double-click to open a folder.");
            else
            {
                footer.Children.Add(new TextBlock
                    { Text = "File Name / Full Path", Margin = new Thickness(0, 6, 0, 3) });
                footer.Children.Add(names);
                choices.Children.Add(formats);
            }
            footer.Children.Add(choices);
            var action = foldersOnly ? "_Select Folder" : save ? "_Save" : "_Open";
            Dialogs.Button(choices, action, async () => await Accept(), "PrimaryButton");
            Dialogs.Button(choices, "_Cancel", Close);
            footer.Children.Add(status);

            // Show file metadata and mirror selected filenames into the editable selection field.
            files.Columns.Add(new DataGridTextColumn { Header = "Name", Binding = new Binding(nameof(FileChoice.Name)),
                Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
            if (!foldersOnly)
                files.Columns.Add(new DataGridTextColumn { Header = "Type",
                    Binding = new Binding(nameof(FileChoice.Type)), Width = 100 });
            var modified = new DataGridTextColumn { Header = "Modified (UTC)",
                SortMemberPath = nameof(FileChoice.Modified),
                Binding = TimeDisplay.Binding(nameof(FileChoice.Modified), "yyyy-MM-dd HH:mm"),
                Width = DataGridLength.Auto };
            TimeDisplay.Label(modified, DataGridColumn.HeaderProperty, "Modified (UTC)");
            files.Columns.Add(modified);

            // Reserve space for the full timestamp while the name column fills the remaining width.
            files.SizeChanged += (sender, e) => modified.MinWidth = 10 * files.FontSize;
            BusyCursor.OnSorting(files);
            files.SelectionChanged += (sender, e) =>
            {
                var selected = files.SelectedItems.Cast<FileChoice>().Where(item => !item.Directory).ToArray();
                if (selected.Length > 0)
                    names.Text = selection = string.Join(Environment.NewLine, selected.Select(item => item.Name));
            };
            files.MouseDoubleClick += async (sender, e) =>
            {
                // Open folders on double-click and accept files only when a real row was clicked.
                if (files.SelectedItem is not FileChoice item || !Dialogs.IsRowClick(files, e)) return;
                if (item.Directory) await ReadFolder(item.Path);
                else await Accept();
            };
            formats.SelectionChanged += async (sender, e) =>
            {
                // Keep the proposed save extension and visible listing consistent with the selected format.
                try
                {
                    FilterIndex = formats.SelectedIndex + 1;
                    if (save && names.Text.Length > 0)
                    {
                        var extension = patterns[formats.SelectedIndex].Split(';')[0];
                        if (extension.StartsWith("*.") && extension != "*.*")
                            names.Text = Path.ChangeExtension(names.Text.Trim().Trim('"'), extension.Substring(1));
                    }
                    if (initialized) await ReadFolder(folder.Text);
                }
                catch (Exception error) { status.Text = CaAdministration.Error(error); }
            };
            panel.Children.Add(files);
            Content = panel;
            Loaded += async (sender, e) =>
            {
                // Initialize format choices and selection behavior once when the picker first becomes visible.
                if (initialized) return;
                var documents = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
                if (foldersOnly)
                {
                    initialized = true;
                    await ReadFolder(string.IsNullOrWhiteSpace(FileName) ? documents : FileName);
                    return;
                }
                var parts = Filter.Split('|');
                patterns = parts.Where((part, i) => i % 2 == 1).ToArray();
                formats.ItemsSource = parts.Where((part, i) => i % 2 == 0).Select(Dialogs.Caption).ToArray();
                formats.SelectedIndex = Math.Max(0, Math.Min(FilterIndex - 1, patterns.Length - 1));
                names.Text = Path.IsPathRooted(FileName) ? Path.GetFileName(FileName) : FileName;
                names.AcceptsReturn = Multiselect;
                names.Height = Multiselect ? 50 : double.NaN;
                files.SelectionMode = Multiselect ? DataGridSelectionMode.Extended : DataGridSelectionMode.Single;
                initialized = true;

                // Start in the supplied file directory or the current user documents folder.
                await ReadFolder(Path.IsPathRooted(FileName) ? Path.GetDirectoryName(FileName) : documents);
            };
            Closing += (sender, e) => generation++;
        }

        private static string FolderPath(string path) =>
            Path.GetFullPath(Environment.ExpandEnvironmentVariables(path.Trim().Trim('"')));

        private async Task ReadFolder(string path)
        {
            // Give this folder request an identity so a later navigation can supersede its result.
            using var cursor = BusyCursor.Enter();
            var request = generation;
            try
            {
                // Clear the old listing before enumerating matching entries off the UI thread.
                folder.Text = path = FolderPath(path);
                request = ++generation;
                files.ItemsSource = null;
                status.Text = "Reading Folder…";
                const int displayLimit = 5000;
                var pattern = foldersOnly ? Array.Empty<string>() :
                    patterns[Math.Max(0, formats.SelectedIndex)].Split(';');
                var rows = await Task.Run(() => new DirectoryInfo(path).EnumerateFileSystemInfos()
                    .Where(item => (item.Attributes & FileAttributes.Directory) != 0 || pattern.Any(filter =>
                        filter == "*.*" || item.Name.EndsWith(filter.TrimStart('*'), StringComparison.OrdinalIgnoreCase)))
                    .Take(displayLimit + 1).Select(item => new FileChoice
                    {
                        Name = item.Name, Path = item.FullName, Directory = (item.Attributes & FileAttributes.Directory) != 0,
                        Modified = item.LastWriteTimeUtc
                    }).OrderByDescending(item => item.Directory).ThenBy(item => item.Name).ToArray());

                // Publish only the current request and cap the displayed list while allowing full-path entry.
                if (request != generation) return;
                files.ItemsSource = rows.Take(displayLimit).ToArray();
                status.Text = rows.Length > displayLimit ? "Showing 5,000 entries. Enter a full path to select " +
                    "another item." : rows.Length == 1 ? "1 Entry" : rows.Length + " Entries";
            }
            catch (Exception error) { if (request == generation) status.Text = CaAdministration.Error(error); }
        }

        private async Task Accept()
        {
            // Keep the selection fixed while filesystem checks and replacement confirmation are pending.
            if (accepting) return;
            accepting = true;
            IsEnabled = false;
            using var cursor = BusyCursor.Enter();
            var request = generation;
            try
            {
                // Accept a highlighted child folder or the path itself, including a newly created folder.
                if (foldersOnly)
                {
                    var path = (files.SelectedItem as FileChoice)?.Path ?? FolderPath(folder.Text);
                    if (!await Task.Run(() => Directory.Exists(path)))
                        throw new DirectoryNotFoundException("Select an existing folder.");
                    if (request != generation) return;
                    FileName = path;
                    DialogResult = true;
                    return;
                }

                // Resolve typed names against the current folder and allow directory entries to navigate.
                var paths = names.Text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                    .Select(name => name.Trim().Trim('"'))
                    .Select(name => Path.GetFullPath(Path.IsPathRooted(name) ? name :
                        Path.Combine(FolderPath(folder.Text), name))).ToArray();
                if (paths.Length == 0 || (!Multiselect && paths.Length != 1))
                    throw new ArgumentException("Enter a file path.");
                var directory = await Task.Run(() => paths.Length == 1 && Directory.Exists(paths[0]));
                if (request != generation) return;
                if (directory) { await ReadFolder(paths[0]); return; }

                // Apply the selected save extension and reject missing files or destination folders.
                var extension = patterns[formats.SelectedIndex].Split(';')[0];
                if (save && !Path.HasExtension(paths[0]) && extension.StartsWith("*.") && extension != "*.*")
                    paths[0] += extension.Substring(1);
                var exists = await Task.Run(() =>
                {
                    if (!save && paths.Any(path => !File.Exists(path)))
                        throw new FileNotFoundException("A selected file does not exist.");
                    if (save && !Directory.Exists(Path.GetDirectoryName(paths[0])))
                        throw new DirectoryNotFoundException("The destination folder does not exist.");
                    return save && File.Exists(paths[0]);
                });
                if (request != generation) return;

                // Confirm replacement before returning the chosen paths to the calling workflow.
                if (exists && !await Dialogs.Confirm(this, "Replace File", paths[0])) return;
                if (request != generation) return;
                Overwrite = exists;
                FileNames = paths;
                FileName = paths[0];
                DialogResult = true;
            }
            catch (Exception error) { status.Text = CaAdministration.Error(error); }
            finally { accepting = false; IsEnabled = true; }
        }

        private sealed class FileChoice
        {
            public string Name { get; set; }
            public string Path { get; set; }
            public DateTime Modified { get; set; }
            public bool Directory { get; set; }
            public string Type => Directory ? "Folder" : "File";
        }
    }
}
