using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Input;
using Microsoft.Windows.Storage.Pickers;
using Windows.System;

namespace Netzwerkscanner;

public sealed partial class MainWindow : Window
{
    public static new MainWindow Current { get; private set; } = null!;
    public AppModel Model { get; } = new();
    readonly Dictionary<NavigationViewItem, (Page Page, Category Category, TextBlock Count)> items = [];
    readonly Dictionary<StoredScan, NavigationViewItem> scanItems = [];
    readonly NavigationViewItemHeader scansHeader = new() { Content = "Gescannte Bereiche" };
    double paneWidth = 340;
    bool isRefreshing, hasDialog;

    public MainWindow()
    {
        Current = this;
        InitializeComponent();
        ExtendsContentIntoTitleBar = true; SetTitleBar(Bar);
        AppWindow.SetIcon("Assets/Netzwerkscanner.ico");
        AppWindow.TitleBar.PreferredHeightOption = TitleBarHeightOption.Tall;
        // Die Fensterknöpfe richten sich sonst nicht nach dem Design des Inhalts.
        void Caption() => AppWindow.TitleBar.PreferredTheme = Root.ActualTheme == ElementTheme.Dark ? TitleBarTheme.Dark : TitleBarTheme.Light;
        Root.ActualThemeChanged += (_, _) => Caption(); Caption();
        var scale = Scale();
        var area = DisplayArea.GetFromWindowId(AppWindow.Id, DisplayAreaFallback.Nearest).WorkArea;
        AppWindow.Resize(new(Math.Min((int)(1360 * scale), area.Width), Math.Min((int)(840 * scale), area.Height)));
        AppWindow.Move(new(area.X + (area.Width - AppWindow.Size.Width) / 2, area.Y + (area.Height - AppWindow.Size.Height) / 2));
        if (AppWindow.Presenter is OverlappedPresenter p) { p.PreferredMinimumWidth = (int)(860 * scale); p.PreferredMinimumHeight = (int)(520 * scale); }

        BuildNavigation();
        Start.Model = Devices.Model = Missing.Model = PlugIn.Model = Foreign.Model = Settings.Model = Pane.Model = Model;
        PlugIn.Setup(Model.PlugIn); Foreign.Setup(Model.Foreign); Settings.Setup(); Devices.Setup(); Missing.Setup();
        Devices.Rename = Pane.Rename = Rename;

        Bar.PaneToggleRequested += (_, _) => Nav.IsPaneOpen = !Nav.IsPaneOpen;
        Search.TextChanged += (_, _) => { if (Model.Query == Search.Text) return; Model.Query = Search.Text; if (Model.Page is Page.Settings or Page.PlugIn or Page.Foreign or Page.Missing && Search.Text.Length > 0) Model.Go(Page.All); Model.Notify(); };
        Range.TextChanged += (_, _) => { if (!isRefreshing && Model.RangeText != Range.Text) { Model.RangeText = Range.Text; Model.Notify(); } };
        Extra.TextChanged += (_, _) => { if (!isRefreshing) Model.ExtraPortsText = Extra.Text; };
        foreach (var box in new[] { Range, Extra }) box.KeyDown += (_, e) => { if (e.Key == VirtualKey.Enter && !Model.IsScanning) { e.Handled = true; Model.StartScan(); } };
        ResetRange.Click += (_, _) => Model.ResetRange();
        ScanButton.Click += (_, _) => Model.ToggleScan();
        AdapterButton.Flyout.Opening += (_, _) => BuildAdapters();
        BuildMenu();
        PaneGrip.Dragged += d => { paneWidth = Math.Clamp(paneWidth - d, 290, 560); PaneColumn.Width = new(paneWidth); };
        AddShortcuts();

        Model.Changed += Refresh;
        Model.Message += (title, text) => _ = Ask(title, text, null);
        Model.ConfirmLargeScan += async text => { if (await Ask("Großen Bereich scannen?", text, "Scannen")) Model.StartScan(confirmed: true); };
        Activated += (_, e) => { if (e.WindowActivationState != WindowActivationState.Deactivated) _ = Model.RefreshAdapters(); };
        Closed += (_, _) => { Model.PlugIn.Stop(); Model.Foreign.Stop(); Model.StopScan(); Model.SaveNotes(); };
        Refresh();
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")] static extern uint GetDpiForWindow(nint window);
    double Scale() => GetDpiForWindow(WinRT.Interop.WindowNative.GetWindowHandle(this)) / 96.0;
    [System.Runtime.InteropServices.DllImport("user32.dll")] static extern bool SetForegroundWindow(nint window);
    public void BringToFront() { if (AppWindow.Presenter is OverlappedPresenter { State: OverlappedPresenterState.Minimized } p) p.Restore(); Activate(); SetForegroundWindow(WinRT.Interop.WindowNative.GetWindowHandle(this)); }

    // MARK: Navigation

    void BuildNavigation()
    {
        void Header(string text) => Nav.MenuItems.Add(new NavigationViewItemHeader { Content = text });
        void Item(string text, string glyph, Page page, Category category = default)
        {
            var count = new TextBlock { Style = (Style)Application.Current.Resources["SecondaryCaption"], VerticalAlignment = VerticalAlignment.Center, Margin = new(8, 0, 4, 0) };
            var item = new NavigationViewItem { Icon = new FontIcon { Glyph = glyph }, Content = Labeled(new TextBlock { Text = text, TextTrimming = TextTrimming.CharacterEllipsis }, count), HorizontalContentAlignment = HorizontalAlignment.Stretch };
            AutomationProperties.SetName(item, text); ToolTipService.SetToolTip(item, null);
            items[item] = (page, category, count); Nav.MenuItems.Add(item);
        }
        Header("Geräte"); Item("Alle Geräte", "\uE8A9", Page.All); Item("Neu", "\uE734", Page.New); Item("Nicht gefunden", "\uF384", Page.Missing);
        Header("Gerät suchen"); Item("Einsteck-Modus", "\uE88E", Page.PlugIn); Item("Fremde IP-Adressen", "\uE774", Page.Foreign);
        Header("Gerätearten"); foreach (var c in Enum.GetValues<Category>()) Item(c.Label(), Glyph.For(c), Page.Category, c);
        Nav.Loaded += (_, _) => { if (Nav.SettingsItem is NavigationViewItem s) s.Content = "Einstellungen"; };
        Nav.ItemInvoked += (_, e) =>
        {
            if (e.IsSettingsInvoked) { Model.Go(Page.Settings); return; }
            if (e.InvokedItemContainer is not NavigationViewItem item) return;
            if (items.TryGetValue(item, out var i)) Model.Go(i.Page, i.Category);
            else if (scanItems.FirstOrDefault(p => ReferenceEquals(p.Value, item)).Key is { } scan) { if (Model.Page is not (Page.All or Page.New or Page.Missing or Page.Category)) Model.Go(Page.All); Model.Show(scan); }
        };
    }

    static Grid Labeled(FrameworkElement left, FrameworkElement right)
    {
        var grid = new Grid { ColumnDefinitions = { new() { Width = new(1, GridUnitType.Star) }, new() { Width = GridLength.Auto } } };
        Grid.SetColumn(right, 1); grid.Children.Add(left); grid.Children.Add(right);
        return grid;
    }

    void RefreshNavigation()
    {
        foreach (var (item, (page, category, count)) in items)
        {
            count.Text = Model.HasScanned && page is not (Page.PlugIn or Page.Foreign) && Model.Count(page, category) is > 0 and var n ? n.ToString() : "";
            if (Model.Page == page && Model.Category == category && !ReferenceEquals(Nav.SelectedItem, item)) Nav.SelectedItem = item;
        }
        if (Model.Page == Page.Settings && Nav.SelectedItem != Nav.SettingsItem) Nav.SelectedItem = Nav.SettingsItem;

        foreach (var gone in scanItems.Keys.Except(Model.Scans).ToList()) { Nav.MenuItems.Remove(scanItems[gone]); scanItems.Remove(gone); }
        if (Model.Scans.Count > 0 != Nav.MenuItems.Contains(scansHeader)) { if (Model.Scans.Count > 0) Nav.MenuItems.Add(scansHeader); else Nav.MenuItems.Remove(scansHeader); }
        for (var i = 0; i < Model.Scans.Count; i++)
        {
            var scan = Model.Scans[i];
            if (!scanItems.TryGetValue(scan, out var item))
            {
                item = scanItems[scan] = new NavigationViewItem { Icon = new FontIcon { Glyph = "\uEC27" }, SelectsOnInvoked = false, HorizontalContentAlignment = HorizontalAlignment.Stretch };
                var menu = new MenuFlyout();
                menu.Add("Erneut scannen", "\uE72C", () => Model.Rescan(scan)); menu.Add("Aus der Liste entfernen", "\uE738", () => Model.Remove(scan));
                item.ContextFlyout = menu;
                Nav.MenuItems.Insert(Nav.MenuItems.IndexOf(scansHeader) + 1 + i, item);
            }
            var text = $"{(scan.Devices.Count == 1 ? "1 Gerät" : $"{scan.Devices.Count} Geräte")}, {scan.Date:t}"; var shown = Model.Shown == scan;
            if (item.Tag as string == text + shown) continue;
            item.Tag = text + shown;
            item.Content = Labeled(new StackPanel
            {
                Padding = new(0, 6, 0, 6),
                Children = { new TextBlock { Text = scan.Range, TextTrimming = TextTrimming.CharacterEllipsis, FontWeight = shown ? Microsoft.UI.Text.FontWeights.SemiBold : Microsoft.UI.Text.FontWeights.Normal }, new TextBlock { Text = text, Style = (Style)Application.Current.Resources["SecondaryCaption"] } }
            }, new FontIcon { Glyph = shown ? "\uE73E" : "", FontSize = 12, Margin = new(8, 0, 4, 0) });
            AutomationProperties.SetName(item, $"{scan.Range}, {text}{(shown ? ", wird angezeigt" : "")}");
        }
        foreach (var item in scanItems.Values) item.IsEnabled = !Model.IsScanning;
    }

    // MARK: Werkzeugleiste

    void BuildAdapters()
    {
        AdapterList.Children.Clear();
        foreach (var group in Model.Adapters.GroupBy(a => a.Group).OrderBy(g => g.Key))
        {
            AdapterList.Children.Add(new TextBlock { Text = NetworkAdapter.GroupLabel(group.Key), Style = (Style)Application.Current.Resources["BodyStrongTextBlockStyle"], Margin = new(0, AdapterList.Children.Count == 0 ? 0 : 12, 0, 4) });
            foreach (var a in group)
            {
                var detail = a.IsLocal ? $"{a.Network}  ·  {a.Note}" : a.Note;
                var box = new CheckBox { IsChecked = Model.SelectedAdapters.Contains(a.Id), MinHeight = 40, Content = new StackPanel { Children = { new TextBlock { Text = a.Name }, new TextBlock { Text = detail, Style = (Style)Application.Current.Resources["SecondaryCaption"] } } } };
                AutomationProperties.SetName(box, $"{a.Name}, {detail}");
                // Ein Adapter muss ausgewählt bleiben.
                box.Click += (_, _) => { Model.SetAdapter(a, box.IsChecked == true); box.IsChecked = Model.SelectedAdapters.Contains(a.Id); };
                AdapterList.Children.Add(box);
            }
        }
        if (AdapterList.Children.Count == 0) AdapterList.Children.Add(new TextBlock { Text = "Kein Netzwerk verbunden", Style = (Style)Application.Current.Resources["Secondary"] });
    }

    void BuildMenu()
    {
        var menu = new MenuFlyout { Placement = Microsoft.UI.Xaml.Controls.Primitives.FlyoutPlacementMode.BottomEdgeAlignedRight };
        menu.Opening += (_, _) =>
        {
            menu.Items.Clear(); var hasRows = Model.HasScanned && Model.Page is Page.All or Page.New or Page.Category && Model.Visible().Count > 0;
            menu.Add("Als CSV exportieren …", "\uE74E", Export, hasRows && !Model.IsScanning, "Strg+E");
            menu.Add("IP-Adressen der angezeigten Geräte kopieren", "\uE8C8", CopyVisible, hasRows, "Strg+Umschalt+C");
            menu.Items.Add(new MenuFlyoutSeparator());
            menu.Add("Vorgeschlagenen Bereich wiederherstellen", "\uE7A7", Model.ResetRange, Model.RangeEdited && !Model.IsScanning);
        };
        MoreButton.Flyout = menu;
    }

    void CopyVisible() { if (Model.Visible() is { Count: > 0 } rows) Model.Copy(string.Join("\r\n", rows.Select(r => r.Device.Ip))); }

    async void Export()
    {
        var rows = Model.Visible();
        if (rows.Count == 0 || Model.IsScanning) return;
        var picker = new FileSavePicker(AppWindow.Id) { SuggestedFileName = Model.ExportName, DefaultFileExtension = ".csv" };
        picker.FileTypeChoices.Add("CSV-Datei", [".csv"]);
        if (await picker.PickSaveFileAsync() is { } file) Model.Export(file.Path, rows);
    }

    void AddShortcuts()
    {
        Root.KeyboardAcceleratorPlacementMode = KeyboardAcceleratorPlacementMode.Hidden;
        void Key(VirtualKey key, VirtualKeyModifiers modifiers, Action work)
        {
            var a = new KeyboardAccelerator { Key = key, Modifiers = modifiers };
            a.Invoked += (_, e) => { e.Handled = true; if (!hasDialog) work(); };
            Root.KeyboardAccelerators.Add(a);
        }
        const VirtualKeyModifiers ctrl = VirtualKeyModifiers.Control, shift = VirtualKeyModifiers.Shift;
        Key(VirtualKey.F5, 0, Model.ToggleScan); Key(VirtualKey.R, ctrl, Model.ToggleScan);
        Key(VirtualKey.F, ctrl, () => Search.Focus(FocusState.Keyboard)); Key(VirtualKey.E, ctrl, Export); Key(VirtualKey.C, ctrl | shift, CopyVisible);
        Key(VirtualKey.K, ctrl, () => { if (!Model.IsScanning) Model.Go(Page.PlugIn); }); Key(VirtualKey.K, ctrl | shift, () => { if (!Model.IsScanning) Model.Go(Page.Foreign); });
        Key(VirtualKey.F2, 0, () => { if (Shown is { } d) Rename(d); });
        for (var i = 0; i < 9; i++) { var index = i; Key(VirtualKey.Number1 + i, ctrl, () => { if (index < Model.Scans.Count) { if (Model.Page is Page.Settings or Page.PlugIn or Page.Foreign) Model.Go(Page.All); Model.Show(Model.Scans[index]); } }); }
    }

    // MARK: Anzeige

    Device? Shown => Model.Watch is { } w ? w.DeviceFor(w.Selection) : Model.HasScanned && Model.Page is Page.All or Page.New or Page.Category ? Model.SelectedDevice : null;

    void Refresh()
    {
        isRefreshing = true;
        var page = Model.Page;
        RefreshNavigation();
        AdapterText.Text = Model.AdapterLabel;
        if (Range.Text != Model.RangeText) Range.Text = Model.RangeText;
        if (Extra.Text != Model.ExtraPortsText) Extra.Text = Model.ExtraPortsText;
        AdapterButton.IsEnabled = Range.IsEnabled = Extra.IsEnabled = !Model.IsScanning;
        ResetRange.Visibility = Model.RangeEdited && !Model.IsScanning ? Visibility.Visible : Visibility.Collapsed;
        ScanText.Text = Model.IsScanning ? "Stopp" : "Scannen"; ScanIcon.Glyph = Model.IsScanning ? "\uE71A" : "\uE768"; ScanButton.IsEnabled = Model.RangeText.Trim().Length > 0;

        void Show(FrameworkElement view, bool on, Action refresh) { view.Visibility = on ? Visibility.Visible : Visibility.Collapsed; if (on) refresh(); }
        var isList = page is Page.All or Page.New or Page.Category;
        Show(Start, !Model.HasScanned && (isList || page == Page.Missing), Start.Refresh);
        Show(Devices, Model.HasScanned && isList, Devices.Refresh);
        Show(Missing, Model.HasScanned && page == Page.Missing, Missing.Refresh);
        Show(PlugIn, page == Page.PlugIn, PlugIn.Refresh); Show(Foreign, page == Page.Foreign, Foreign.Refresh); Show(Settings, page == Page.Settings, Settings.Refresh);
        Tools.Visibility = page == Page.Settings ? Visibility.Collapsed : Visibility.Visible;

        var device = Shown;
        Pane.Visibility = PaneGrip.Visibility = device is null ? Visibility.Collapsed : Visibility.Visible;
        PaneColumn.Width = new(device is null ? 0 : paneWidth);
        Pane.Show(device);

        StatusText.Text = Model.IsScanning ? Model.Phase : Model.Watch?.End is { } end ? $"Läuft, bis du die Seite verlässt, längstens bis {end:t}" : Model.Notice ?? (Model.Watch is not null ? "Läuft nicht im Hintergrund"
            : Model.HasScanned ? $"{Counted()}{Model.Summary}" : Model.History.LastScan is { } last ? $"Letzter Scan: {last:f}" : "Noch kein Scan auf diesem PC");
        ToolTipService.SetToolTip(StatusText, Model.Summary.Length > 80 && Model.HasScanned ? Model.Summary : null);
        StatusProgress.Visibility = Model.IsScanning ? Visibility.Visible : Visibility.Collapsed; StatusProgress.Value = Model.Progress;
        isRefreshing = false;
    }
    string Counted() => Model.Page is Page.All or Page.New or Page.Category ? Devices.ShownCount switch { 1 => "1 Gerät  ·  ", var n => $"{n} Geräte  ·  " } : "";

    // MARK: Dialoge

    public async Task<bool> Ask(string title, string text, string? action)
    {
        var dialog = new ContentDialog { Title = title, Content = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true }, CloseButtonText = action is null ? "OK" : "Abbrechen" };
        if (action is not null) { dialog.PrimaryButtonText = action; dialog.DefaultButton = ContentDialogButton.Primary; }
        return await Present(dialog) == ContentDialogResult.Primary;
    }

    /// Windows erlaubt nur einen Dialog gleichzeitig.
    public async Task<ContentDialogResult> Present(ContentDialog dialog)
    {
        if (hasDialog || Root.XamlRoot is null) return ContentDialogResult.None;
        hasDialog = true; dialog.XamlRoot = Root.XamlRoot;
        try { return await dialog.ShowAsync(); } finally { hasDialog = false; }
    }

    async void Rename(Device device)
    {
        if (Model.IsScanning) return;
        var box = new TextBox { Text = Model.History.Known(device)?.CustomName ?? "", PlaceholderText = device.Name, MaxLength = 100 };
        AutomationProperties.SetName(box, "Name"); box.SelectAll();
        var dialog = new ContentDialog
        {
            Title = "Gerät umbenennen", PrimaryButtonText = "Speichern", CloseButtonText = "Abbrechen", DefaultButton = ContentDialogButton.Primary,
            Content = new StackPanel { Spacing = 8, MinWidth = 340, Children = { box, new TextBlock { Text = "Leer lassen, um den erkannten Namen zu verwenden.", Style = (Style)Application.Current.Resources["SecondaryCaption"] } } }
        };
        if (await Present(dialog) == ContentDialogResult.Primary) Model.Rename(device, box.Text);
    }
}
