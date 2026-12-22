using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Media;

namespace NetworkScanner;

public sealed partial class SettingsView : UserControl
{
    public AppModel Model = null!;
    string siteState = "-"; bool arePortsBuilt;
    public SettingsView() => InitializeComponent();

    public void Setup()
    {
        Tabs.SelectionChanged += (_, _) => { Model.SettingsTab = (SettingsTab)Math.Max(0, Tabs.Items.IndexOf(Tabs.SelectedItem)); Refresh(); };
        AddPort.Click += (_, _) => { var entry = new PortEntry("", ""); Model.PortEntries.Insert(0, entry); Model.SavePorts(); PortRows.Children.Insert(0, PortRow(entry)); ((PortRows.Children[0] as Border)?.Tag as TextBox)?.Focus(FocusState.Programmatic); };
        ResetPorts.Click += async (_, _) => { if (await MainWindow.Current.Ask(L("Reset the port list?"), L("Your own entries will be lost."), L("Reset"))) { Model.SetPorts(PortEntry.Defaults); arePortsBuilt = false; Refresh(); } };
        ClearHistory.Click += async (_, _) => { if (await MainWindow.Current.Ask(L("Delete the history?"), L("Your own names and notes will be lost. The next scan counts as the first one again."), L("Delete"))) Model.ClearHistory(); };
        AutoUpdate.IsOn = Model.Options.Updates;
        AutoUpdate.Toggled += (_, _) => { Model.SetOptions(Model.Options with { Updates = AutoUpdate.IsOn }); if (AutoUpdate.IsOn) _ = Model.Updater.Check(); };
        VersionText.Text = L($"Version {Updater.Installed}");
        UpdateButton.Click += (_, _) => { if (Model.Updater.State == UpdateState.Ready) Model.Updater.Restart(); else if (Model.Updater.State == UpdateState.Available) MainWindow.OpenDownloads(); else _ = Model.Updater.Check(byUser: true); };
    }

    public void Refresh()
    {
        var tab = Model.SettingsTab;
        if (Tabs.SelectedItem != Tabs.Items[(int)tab]) Tabs.SelectedItem = Tabs.Items[(int)tab];
        PortsPage.Visibility = Look.When(tab == SettingsTab.Ports); SitesPage.Visibility = Look.When(tab == SettingsTab.Sites); HistoryPage.Visibility = Look.When(tab == SettingsTab.History); UpdatesPage.Visibility = Look.When(tab == SettingsTab.Updates);
        var updates = Model.Updater; UpdateText.Text = updates.Status; UpdateButton.IsEnabled = !updates.IsBusy && !(updates.State == UpdateState.Ready && Model.IsScanning);
        UpdateButton.Content = updates.State switch { UpdateState.Ready => L("Restart Now"), UpdateState.Available => L("Open Download Page"), _ => L("Check for Updates") };
        if (tab == SettingsTab.Ports && !arePortsBuilt) { arePortsBuilt = true; PortRows.Children.Clear(); foreach (var e in Model.PortEntries) PortRows.Children.Add(PortRow(e)); }
        if (tab == SettingsTab.Sites) BuildSites();
        int nets = Model.History.Networks.Count, devices = Model.History.Networks.Values.Sum(n => n.Devices.Count);
        HistoryText.Text = L($"{(devices == 1 ? L("1 known device") : L($"{devices} known devices"))} in {(nets == 1 ? L("1 network") : L($"{nets} networks"))}"); ClearHistory.IsEnabled = nets > 0 && !Model.IsScanning;
    }

    static readonly OpenWith[] Choices = Enum.GetValues<OpenWith>();

    Border PortRow(PortEntry entry)
    {
        var active = new ToggleSwitch { IsOn = entry.Enabled, OnContent = "", OffContent = "", MinWidth = 0, Width = 48 };
        var name = new TextBox { Text = entry.Name, PlaceholderText = "Name" };
        var ports = new TextBox { Text = entry.Ports, PlaceholderText = "z. B. 8090" };
        var warning = new FontIcon { Glyph = "\uE7BA", FontSize = 16, Foreground = (Brush)Application.Current.Resources["SystemFillColorCautionBrush"] };
        var open = new ComboBox { ItemsSource = Choices.Select(c => c == OpenWith.None ? L("Do not open") : L($"Open with {c.Label()}")).ToList(), SelectedIndex = Array.IndexOf(Choices, entry.OpenWith), HorizontalAlignment = HorizontalAlignment.Stretch };
        var remove = new Button { Style = Look.Style("IconButton"), Content = new FontIcon { Glyph = "\uE74D", FontSize = 14 } };
        AutomationProperties.SetName(active, L($"Check {entry.Name}")); AutomationProperties.SetName(name, "Name"); AutomationProperties.SetName(ports, "Ports"); AutomationProperties.SetName(open, L("Open With")); AutomationProperties.SetName(remove, L($"Remove {entry.Name}"));
        ToolTipService.SetToolTip(warning, L("Not a valid port. This entry is skipped.")); ToolTipService.SetToolTip(remove, L("Remove"));
        void Check() => warning.Visibility = Look.When(entry.Parsed is not { IsEmpty: false });
        Check();
        var grid = new Grid { ColumnSpacing = 12 };
        foreach (var w in new GridLength[] { GridLength.Auto, new(3, GridUnitType.Star), new(2, GridUnitType.Star), new(20), new(2, GridUnitType.Star), GridLength.Auto }) grid.ColumnDefinitions.Add(new() { Width = w });
        foreach (var (e, i) in new FrameworkElement[] { active, name, ports, warning, open, remove }.Select((e, i) => (e, i))) { Grid.SetColumn(e, i); e.VerticalAlignment = VerticalAlignment.Center; grid.Children.Add(e); }
        var card = new Border { Style = Look.Style("Card"), Padding = new(16, 8, 8, 8), Child = grid, Tag = name };
        active.Toggled += (_, _) => { entry.Enabled = active.IsOn; Model.SavePorts(); };
        name.TextChanged += (_, _) => entry.Name = name.Text; ports.TextChanged += (_, _) => { entry.Ports = ports.Text; Check(); };
        name.LostFocus += (_, _) => { if (entry.Name.Trim().Length == 0) name.Text = entry.Name = $"Port {entry.Ports.Trim()}".Trim(); Model.SavePorts(); }; ports.LostFocus += (_, _) => Model.SavePorts();
        open.SelectionChanged += (_, _) => { if (open.SelectedIndex < 0) return; entry.OpenWith = Choices[open.SelectedIndex]; Model.SavePorts(); };
        remove.Click += (_, _) => { Model.PortEntries.Remove(entry); Model.SavePorts(); PortRows.Children.Remove(card); };
        return card;
    }

    void BuildSites()
    {
        var nets = Model.SiteAdapters; var state = string.Join('|', nets.Select(a => $"{a.Network}{a.Note}"));
        if (state == siteState) return;
        siteState = state; SiteRows.Children.Clear();
        foreach (var a in nets) SiteRows.Children.Add(SiteRow(a));
        if (nets.Count == 0) SiteRows.Children.Add(new InfoBar { IsOpen = true, IsClosable = false, Title = L("No Remote Networks"), Message = L("Connect Tailscale or a VPN and the networks will appear here.") });
    }

    Border SiteRow(NetworkAdapter adapter)
    {
        var entry = Model.Site(adapter); var net = adapter.Network.ToString();
        var active = new ToggleSwitch { IsOn = entry.Enabled, OnContent = "", OffContent = "", MinWidth = 0, Width = 48 };
        var label = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Children = { new TextBlock { Text = net }, new TextBlock { Text = adapter.Note, Style = Look.Style("SecondaryCaption"), TextTrimming = TextTrimming.CharacterEllipsis, TextWrapping = TextWrapping.NoWrap } } };
        var target = new TextBox { Text = entry.Target, PlaceholderText = "root@router" }; var test = new Button { Content = L("Test") };
        var busy = new ProgressBar { IsIndeterminate = true, Visibility = Visibility.Collapsed, Margin = new(0, 8, 0, 0) }; var result = new InfoBar { IsClosable = false, Margin = new(0, 8, 0, 0), Visibility = Visibility.Collapsed };
        AutomationProperties.SetName(active, L($"Query {net} over SSH")); AutomationProperties.SetName(target, L($"SSH target for {net}")); AutomationProperties.SetName(test, L($"Test {net}"));
        ToolTipService.SetToolTip(target, L("User and router, e.g. root@router or pi@router:2222")); ToolTipService.SetToolTip(test, L("Signs in to the router once without querying the network"));
        void Say(InfoBarSeverity severity, string? text) { result.Severity = severity; result.Message = text ?? ""; result.IsOpen = text is not null; result.Visibility = Look.When(text is not null); }
        void Check() { var valid = RemoteSite.IsValid(target.Text.Trim()); active.IsEnabled = test.IsEnabled = valid; if (!valid) active.IsOn = false; Say(InfoBarSeverity.Warning, valid || target.Text.Trim().Length == 0 ? null : L("Not a valid SSH target. Example: root@router")); }
        void Store() => Model.SetSite(adapter, new(target.Text.Trim(), active.IsOn));
        Check();
        active.Toggled += (_, _) => Store(); target.TextChanged += (_, _) => { Check(); Store(); };
        test.Click += async (_, _) =>
        {
            var text = target.Text.Trim(); test.IsEnabled = false; busy.Visibility = Visibility.Visible; Say(default, null);
            var (ok, answer) = await Task.Run(() => { try { return (true, RemoteRouter.Check(new(adapter.Network, text))); } catch (RemoteFailure e) { return (false, e.Message); } });
            busy.Visibility = Visibility.Collapsed; test.IsEnabled = RemoteSite.IsValid(target.Text.Trim());
            if (target.Text.Trim() == text) Say(ok ? InfoBarSeverity.Success : InfoBarSeverity.Warning, answer);
        };
        var grid = new Grid { ColumnSpacing = 12 };
        foreach (var w in new GridLength[] { GridLength.Auto, new(1, GridUnitType.Star), new(240), GridLength.Auto }) grid.ColumnDefinitions.Add(new() { Width = w });
        foreach (var (e, i) in new FrameworkElement[] { active, label, target, test }.Select((e, i) => (e, i))) { Grid.SetColumn(e, i); e.VerticalAlignment = VerticalAlignment.Center; grid.Children.Add(e); }
        return new Border { Style = Look.Style("Card"), Padding = new(16, 8, 12, 8), Child = new StackPanel { Children = { grid, busy, result } } };
    }
}
