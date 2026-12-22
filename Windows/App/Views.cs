using System.Collections.ObjectModel;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.System;

namespace NetworkScanner;

static class Look
{
    public static Style Style(string key) => (Style)Application.Current.Resources[key];
    public static Visibility When(bool on) => on ? Visibility.Visible : Visibility.Collapsed;
}

public sealed partial class StartView : UserControl
{
    public AppModel Model = null!;
    public StartView() { InitializeComponent(); Go.Click += (_, _) => Model.StartScan(); }
    public void Refresh()
    {
        var has = Model.RangeText.Trim().Length > 0;
        Title.Text = has ? Model.RangeText : L("No Network Found");
        Info.Text = has ? L($"Suggested from {Model.AdapterLabel}. You can change the adapter and range above.") : L("Connect the PC to a network.");
        Go.IsEnabled = has;
    }
}

public sealed partial class DeviceList : UserControl
{
    public AppModel Model = null!;
    public Action<Device> Rename = _ => { };
    public int ShownCount { get; private set; }
    readonly Columns columns = new(250, 120, 170, 150);
    readonly Dictionary<IPv4, Row> rows = [];
    readonly ObservableCollection<Row> flat = [];
    string groupState = "", chipState = "";
    bool isSyncing;
    Action? emptyAction;

    public DeviceList() => InitializeComponent();

    public void Setup()
    {
        Combine.ItemsSource = new[] { L("Match Any"), L("Match All") }; Combine.SelectedIndex = 0;
        Header.Setup(columns, ["Name", L("IP Address"), L("Vendor"), L("MAC Address"), L("Services")], i => { Model.SortDescending = Model.SortColumn == i && !Model.SortDescending; Model.SortColumn = i; Model.Notify(); });
        List.ItemsSource = flat;
        List.SelectionChanged += (_, _) => { if (isSyncing) return; Model.Selection = [.. List.SelectedItems.OfType<Row>().Select(r => r.Device.Ip)]; Model.Notify(); };
        List.DoubleTapped += (_, e) => { if ((e.OriginalSource as FrameworkElement)?.DataContext is Row r) Model.Open(r.Device); };
        List.PreviewKeyDown += (_, e) =>
        {
            var ctrl = Microsoft.UI.Input.InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Control).HasFlag(Windows.UI.Core.CoreVirtualKeyStates.Down);
            var shift = Microsoft.UI.Input.InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Shift).HasFlag(Windows.UI.Core.CoreVirtualKeyStates.Down);
            if (e.Key == VirtualKey.Enter && Model.SelectedDevice is { } d) { e.Handled = true; Model.Open(d); }
            else if (e.Key == VirtualKey.C && ctrl && !shift && Selected is { Count: > 0 } s) { e.Handled = true; CopyIps(s); }
        };
        Lists.SelectOnRightClick(List);
        var menu = new MenuFlyout(); menu.Opening += (_, _) => BuildMenu(menu); List.ContextFlyout = menu;

        FilterFlyout.Opening += (_, _) => BuildServices();
        OtherPort.TextChanged += (_, _) => OtherPortAdd.IsEnabled = ushort.TryParse(OtherPort.Text, out var n) && n > 0;
        void Add() { if (!OtherPortAdd.IsEnabled) return; var p = ushort.Parse(OtherPort.Text).ToString(); if (!Model.Filters.Contains(p)) Model.ToggleFilter(p); OtherPort.Text = ""; FilterFlyout.Hide(); }
        OtherPortAdd.Click += (_, _) => Add(); OtherPort.KeyDown += (_, e) => { if (e.Key == VirtualKey.Enter) { e.Handled = true; Add(); } };
        EditPorts.Click += (_, _) => { FilterFlyout.Hide(); Model.SettingsTab = SettingsTab.Ports; Model.Go(Page.Settings); };
        Combine.SelectionChanged += (_, _) => { Model.MatchAll = Combine.SelectedIndex == 1; Model.Notify(); };
        ClearFilters.Click += (_, _) => Model.ClearFilters();
        CopyNew.Click += (_, _) => Model.Copy(string.Join("\r\n", rows.Values.Where(r => r.Item.IsNew).OrderBy(r => r.Device.Ip).Select(r => r.Ip)));
        EmptyButton.Click += (_, _) => emptyAction?.Invoke();
    }

    List<Device> Selected => [.. Model.Selection.Order().Select(ip => Model.Devices.GetValueOrDefault(ip)).OfType<Device>()];
    void CopyIps(List<Device> list) => Model.Copy(string.Join("\r\n", list.Select(d => d.Ip)));

    void BuildMenu(MenuFlyout menu)
    {
        menu.Items.Clear();
        if (Selected is not { Count: > 0 } list) { menu.Hide(); return; }
        menu.Add(list.Count == 1 ? L("Copy IP Address") : L($"Copy {list.Count} IP Addresses"), "\uE8C8", () => CopyIps(list), keys: L("Ctrl+C"));
        if (list is not [var d]) return;
        if (d.Mac is { } mac) menu.Add(L("Copy MAC Address"), null, () => Model.Copy(mac));
        if (d.PrimaryPort is not null) menu.Items.Add(new MenuFlyoutSeparator());
        foreach (var p in d.Ports.Where(p => p.OpenWith != OpenWith.None)) menu.Add(L($"Open {p.Service} (Port {p.Number})"), p == d.PrimaryPort ? "\uE8A7" : null, () => Model.Open(d, p), keys: p == d.PrimaryPort ? L("Enter") : null);
        menu.Items.Add(new MenuFlyoutSeparator());
        menu.Add(L("Rename"), "\uE8AC", () => Rename(d), !Model.IsScanning, "F2");
        menu.Add(L("Check All Ports"), "\uE773", () => Model.Sweep(d), !Model.IsScanning && Model.SweepProgress(d) is null);
        menu.Add(L("Wake Up (Wake-on-LAN)"), "\uE7E8", () => Model.Wake([(Model.Name(d), d.Mac, d.Ip)]), Model.CanWake(d.Mac, d.Ip));
    }

    void BuildServices()
    {
        ServiceList.Children.Clear();
        foreach (var s in Model.Services)
        {
            var line = new Grid { ColumnDefinitions = { new() { Width = new(1, GridUnitType.Star) }, new() { Width = GridLength.Auto } } };
            var count = new TextBlock { Text = s.Count.ToString(), Style = Look.Style("SecondaryCaption"), VerticalAlignment = VerticalAlignment.Center }; Grid.SetColumn(count, 1);
            line.Children.Add(new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Children = { new TextBlock { Text = s.Name }, new TextBlock { Text = s.Ports, Style = Look.Style("SecondaryCaption"), VerticalAlignment = VerticalAlignment.Center } } }); line.Children.Add(count);
            var box = new CheckBox { Content = line, IsChecked = Model.Filters.Contains(s.Name), HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Stretch };
            AutomationProperties.SetName(box, $"{s.Name}, " + L($"{s.Count} devices")); box.Click += (_, _) => Model.ToggleFilter(s.Name);
            ServiceList.Children.Add(box);
        }
        if (ServiceList.Children.Count == 0) ServiceList.Children.Add(new TextBlock { Text = L("No open ports found yet"), Style = Look.Style("Secondary") });
    }

    public void Refresh()
    {
        var items = Model.Visible(); ShownCount = items.Count;
        Header.ShowSort(Model.SortColumn, Model.SortDescending);
        RefreshFilter(items.Count);

        foreach (var gone in rows.Keys.Where(ip => !Model.Devices.ContainsKey(ip)).ToList()) rows.Remove(gone);
        List<Row> wanted = [];
        foreach (var i in items) { if (!rows.TryGetValue(i.Device.Ip, out var row)) rows[i.Device.Ip] = row = new(columns); row.Item = i; wanted.Add(row); }
        isSyncing = true;
        List<Row> fresh = [.. wanted.Where(r => r.Item.IsNew)], known = [.. wanted.Where(r => !r.Item.IsNew)];
        // With new devices the list is split into two groups, otherwise it stays flat.
        var state = fresh.Count == 0 ? "" : string.Join(',', wanted.Select(r => r.Ip + (r.Item.IsNew ? "*" : "")));
        if (state.Length == 0) { if (groupState.Length > 0) { Grouped.Source = null; List.ItemsSource = flat; } Lists.Sync(flat, wanted); }
        else if (state != groupState)
        {
            Grouped.Source = new List<Group<Row>> { new(L($"New since last scan: {fresh.Count}"), fresh), new(L($"Already known: {known.Count}"), known) }.Where(g => g.Count > 0).ToList();
            List.ItemsSource = Grouped.View; flat.Clear();
        }
        groupState = state;
        var selected = List.SelectedItems.OfType<Row>().Select(r => r.Device.Ip).ToHashSet();
        if (!selected.SetEquals(Model.Selection.Where(ip => rows.TryGetValue(ip, out var r) && wanted.Contains(r))))
        {
            List.SelectedItems.Clear();
            foreach (var r in wanted.Where(r => Model.Selection.Contains(r.Device.Ip))) List.SelectedItems.Add(r);
        }
        isSyncing = false;

        NewBar.IsOpen = fresh.Count > 0; NewBar.Visibility = Look.When(fresh.Count > 0);
        NewBar.Title = fresh.Count == 1 ? L("1 new device") : L($"{fresh.Count} new devices"); NewBar.Message = Model.Baseline is { } b ? L($"Compared with {b:g}") : "";
        CopyNew.Content = fresh.Count == 1 ? L("Copy IP Address") : L("Copy IP Addresses");

        Empty.Visibility = Look.When(items.Count == 0); Header.Visibility = Look.When(items.Count > 0);
        if (items.Count > 0) return;
        void Say(string glyph, string title, string text, string? button = null, Action? action = null) { EmptyIcon.Glyph = glyph; EmptyTitle.Text = title; EmptyText.Text = text; EmptyButton.Visibility = Look.When(button is not null); EmptyButton.Content = button; emptyAction = action; }
        if (Model.IsScanning) Say("\uE968", L("Searching"), L("Devices appear as soon as they respond."));
        else if (Model.UnscannedPorts is [var port, ..]) Say("\uE9CE", L($"Port {port} Was Not Scanned"), L("The last scan did not check this port."), L($"Scan Again with Port {port}"), Model.ScanMissingPorts);
        else if (Model.Devices.Count == 0) Say("\uF384", L("No Devices Found"), L("Nothing responded in this range."));
        else if (Model.Page == Page.New && Model.Filters.Count == 0 && Model.Query.Length == 0) Say("\uE734", L("No New Devices"), Model.Baseline is null ? L("This was the first scan of this network. New devices will appear here from the next scan on.") : L("Nothing has been added since the last scan."));
        else Say("\uE71C", L("No Matching Devices"), L("Change the filter or the search."));
    }

    void RefreshFilter(int count)
    {
        var state = string.Join('|', Model.Filters);
        if (state != chipState)
        {
            chipState = state; Chips.Children.Clear();
            foreach (var f in Model.Filters)
            {
                var title = ushort.TryParse(f, out _) ? $"Port {f}" : f;
                var chip = new Button { Style = Look.Style("AccentButtonStyle"), CornerRadius = new(16), Padding = new(12, 4, 10, 5), Content = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Children = { new TextBlock { Text = title }, new FontIcon { Glyph = "\uE711", FontSize = 10 } } } };
                AutomationProperties.SetName(chip, L($"Remove filter {title}")); chip.Click += (_, _) => Model.ToggleFilter(f);
                Chips.Children.Add(chip);
            }
        }
        Combine.Visibility = Look.When(Model.Filters.Count > 1); ClearFilters.Visibility = Look.When(Model.Filters.Count > 0);
        FilterInfo.Text = Model.Filters.Count == 0 ? L("Show only devices that use a certain protocol") : L($"{count} of {Model.Devices.Count} devices");
    }
}

public sealed partial class MissingList : UserControl
{
    public AppModel Model = null!;
    readonly Columns columns = new(250, 140, 170, 150);
    int sortColumn = 4; bool descending = true; string state = "";

    public MissingList() => InitializeComponent();
    public void Setup()
    {
        Header.Setup(columns, ["Name", L("Last IP Address"), L("Vendor"), L("MAC Address"), L("Last Seen")], i => { descending = sortColumn == i && !descending; sortColumn = i; Refresh(); });
        List.SelectionChanged += (_, _) => RefreshButton();
        WakeButton.Click += (_, _) => Wake();
        Lists.SelectOnRightClick(List);
        var menu = new MenuFlyout(); List.ContextFlyout = menu;
        menu.Opening += (_, _) =>
        {
            menu.Items.Clear(); var chosen = Chosen;
            if (chosen.Count == 0) { menu.Hide(); return; }
            menu.Add(L("Wake Up (Wake-on-LAN)"), "\uE7E8", Wake, chosen.Any(m => Model.CanWake(m.Mac, m.Ip)));
            menu.Add(L("Copy MAC Address"), "\uE8C8", () => Model.Copy(string.Join("\r\n", chosen.Select(m => m.Mac).OfType<string>())), chosen.Any(m => m.Mac is not null));
            menu.Items.Add(new MenuFlyoutSeparator());
            menu.Add(L("Remove from History"), "\uE74D", () => Model.Forget(chosen));
        };
    }
    List<ScanHistory.Missing> Chosen => [.. List.SelectedItems.OfType<MissingRow>().Select(r => r.Item)];
    void Wake() => Model.Wake(Chosen.Select(m => (m.Name, m.Mac, m.Ip)));
    void RefreshButton() => WakeButton.IsEnabled = Chosen.Any(m => Model.CanWake(m.Mac, m.Ip));

    public void Refresh()
    {
        var items = Model.Missing;
        IEnumerable<ScanHistory.Missing> By<T>(Func<ScanHistory.Missing, T> key, IComparer<T>? c = null) => descending ? items.OrderByDescending(key, c) : items.OrderBy(key, c);
        List<ScanHistory.Missing> sorted = [.. sortColumn switch { 0 => By(m => m.Name, AppModel.Natural), 1 => By(m => m.Ip), 2 => By(m => m.Vendor ?? "", AppModel.Natural), 3 => By(m => m.Mac ?? ""), _ => By(m => m.LastSeen) }];
        Header.ShowSort(sortColumn, descending); Header.Visibility = Look.When(items.Count > 0);
        var next = string.Join('\n', sorted);
        if (next != state)
        {
            state = next; var keys = Chosen.Select(m => m.Network + m.Key).ToHashSet();
            var list = sorted.Select(m => new MissingRow(columns, m)).ToList(); List.ItemsSource = list;
            foreach (var r in list.Where(r => keys.Contains(r.Item.Network + r.Item.Key))) List.SelectedItems.Add(r);
        }
        RefreshButton();
        Empty.Visibility = Look.When(items.Count == 0); EmptyIcon.Glyph = Model.IsScanning ? "\uE968" : "\uE73E";
        EmptyTitle.Text = Model.IsScanning ? L("Searching") : L("All Known Devices Responded");
        EmptyText.Text = Model.IsScanning ? L("Missing devices appear after the scan.") : L("Devices from earlier scans of this range appear here when they are missing.");
    }
}

public sealed partial class DevicePane : UserControl
{
    public AppModel Model = null!;
    public Action<Device> Rename = _ => { };
    Device? device; string shownState = ""; string noteKey = "";

    public DevicePane()
    {
        InitializeComponent();
        CopyIp.Click += (_, _) => Model.Copy(device!.Ip.ToString());
        OpenButton.Click += (_, _) => Model.Open(device!); RenameButton.Click += (_, _) => Rename(device!);
        SweepButton.Click += (_, _) => Model.Sweep(device!); SweepStop.Click += (_, _) => Model.CancelSweep(device!);
        Note.TextChanged += (_, _) => { if (device is { } d && noteKey == d.Network + d.Key && Note.Text != (Model.History.Known(d)?.Note ?? "")) Model.SetNote(d, Note.Text); };
        Note.LostFocus += (_, _) => Model.SaveNotes();
        AskRouter.Click += (_, _) => { Model.SettingsTab = SettingsTab.Sites; Model.Go(Page.Settings); };
    }

    public void Show(Device? next)
    {
        device = next;
        if (next is not { } d) { noteKey = ""; return; }
        var known = Model.History.Known(d); var name = Model.Name(d);
        RenameButton.IsEnabled = !Model.IsScanning && known is not null;
        var progress = Model.SweepProgress(d);
        SweepRunning.Visibility = Look.When(progress is not null); SweepIdle.Visibility = Look.When(progress is null); SweepButton.IsEnabled = !Model.IsScanning;
        if (progress is { } p) { SweepBar.Value = p; SweepText.Text = L($"Checking all ports, {p:P0}"); }
        if (noteKey != d.Network + d.Key) { noteKey = ""; Note.Text = known?.Note ?? ""; noteKey = d.Network + d.Key; }
        Note.Visibility = Look.When(known is not null);

        // The rest rarely changes. Rebuild only for new content, otherwise a text selection would be lost.
        var state = $"{name}{d.Ip}{d.Kind}{d.Mac}{d.Vendor}{d.Model}{d.Firmware}{d.Latency}{d.FullPortScan}{d.Adapter}{known?.FirstSeen}{string.Join('|', d.Evidence)}{string.Join('|', d.Ports)}{Model.HasSite(d)}";
        if (state == shownState) return;
        shownState = state;
        Icon.Glyph = Glyph.For(d); DeviceName.Text = name; Kind.Text = d.Kind; Ip.Text = d.Ip.ToString();
        OpenButton.Visibility = Look.When(d.PrimaryPort is not null); OpenColumn.Width = d.PrimaryPort is null ? new(0) : new(1, GridUnitType.Star);
        OpenButton.Content = d.PrimaryPort is not { } main ? "" : main.OpenWith.IsWeb() ? L("Web Interface") : L($"Open {main.Service}");

        Evidence.Children.Clear();
        foreach (var text in d.Evidence)
        {
            var line = new Grid { ColumnSpacing = 10, ColumnDefinitions = { new() { Width = GridLength.Auto }, new() { Width = new(1, GridUnitType.Star) } } };
            var t = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap }; Grid.SetColumn(t, 1);
            line.Children.Add(new FontIcon { Glyph = "\uE73E", FontSize = 12, VerticalAlignment = VerticalAlignment.Top, Margin = new(0, 4, 0, 0), Foreground = (Brush)Application.Current.Resources["SystemFillColorSuccessBrush"] }); line.Children.Add(t);
            Evidence.Children.Add(line);
        }
        if (d.Evidence.Count == 0) Evidence.Children.Add(new TextBlock { Text = L("Still being examined"), Style = Look.Style("Secondary") });

        Ports.Children.Clear();
        foreach (var port in d.Ports)
        {
            var line = new Grid { MinHeight = 34, ColumnDefinitions = { new() { Width = new(56) }, new() { Width = new(1, GridUnitType.Star) }, new() { Width = GridLength.Auto } } };
            var text = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Children = { new TextBlock { Text = port.Service } } }; Grid.SetColumn(text, 1);
            if (!string.IsNullOrEmpty(port.Detail)) text.Children.Add(new TextBlock { Text = port.Detail, Style = Look.Style("SecondaryCaption"), MaxLines = 2, TextTrimming = TextTrimming.CharacterEllipsis });
            line.Children.Add(new TextBlock { Text = port.Number.ToString(), VerticalAlignment = VerticalAlignment.Center }); line.Children.Add(text);
            if (port.OpenWith != OpenWith.None)
            {
                var open = new Button { Style = Look.Style("IconButton"), Content = new FontIcon { Glyph = "\uE8A7", FontSize = 14 } }; Grid.SetColumn(open, 2);
                ToolTipService.SetToolTip(open, L($"Open {port.Service}")); AutomationProperties.SetName(open, L($"Open {port.Service} on port {port.Number}")); open.Click += (_, _) => Model.Open(d, port);
                line.Children.Add(open);
            }
            Ports.Children.Add(line);
        }
        if (d.Ports.Count == 0) Ports.Children.Add(new TextBlock { Text = d.FullPortScan is null ? L("None of the checked ports is open") : L("No open ports"), Style = Look.Style("Secondary") });
        SweepDate.Text = d.FullPortScan is { } date ? L($"All ports checked at {date:t}") : ""; SweepDate.Visibility = Look.When(d.FullPortScan is not null);

        ProductFacts.Children.Clear(); Fact(ProductFacts, L("Model"), d.Model); Fact(ProductFacts, "Firmware", d.Firmware); Product.Visibility = Look.When(ProductFacts.Children.Count > 0);
        Facts.Children.Clear();
        Fact(Facts, "MAC", d.Mac ?? L("Not visible")); Fact(Facts, L("Vendor"), d.Vendor ?? (d.IsRandomMac ? L("Private address") : L("Unknown"))); Fact(Facts, "Adapter", d.Adapter);
        Fact(Facts, L("Response Time"), d.Latency is { } l ? (l * 1000).ToString(l < 0.01 ? "0.0" : "0") + " ms" : null); Fact(Facts, L("First Seen"), known?.FirstSeen.ToString("g"));
        AskRouter.Visibility = Look.When(d.Mac is null && d.IsRouted && !Model.HasSite(d));
    }

    static void Fact(StackPanel panel, string key, string? value)
    {
        if (string.IsNullOrEmpty(value)) return;
        var line = new Grid { ColumnSpacing = 12, ColumnDefinitions = { new() { Width = GridLength.Auto }, new() { Width = new(1, GridUnitType.Star) } } };
        var text = new TextBlock { Text = value, TextWrapping = TextWrapping.Wrap, TextAlignment = TextAlignment.Right, IsTextSelectionEnabled = true }; Grid.SetColumn(text, 1);
        line.Children.Add(new TextBlock { Text = key, Style = Look.Style("Secondary") }); line.Children.Add(text);
        panel.Children.Add(line);
    }
}
