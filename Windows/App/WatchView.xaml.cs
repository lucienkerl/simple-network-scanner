using System.Diagnostics;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Media;

namespace NetworkScanner;

public sealed class WatchRow(WatchModel watch, WatchItem item, AppModel model, Action<IPv4> connect)
{
    readonly Device? device = watch.DeviceFor(item.Mac);
    public WatchItem Item => item;
    public string Icon => Glyph.For(device);
    public string Name { get; } = watch.Name(item);
    (string Text, char Kind) Label => item.LocalIp is not null ? (L("Second address"), 'q') : item.IsLinkLocal ? (L("No DHCP"), 'c') : item.IsForeign ? (L("Foreign IP"), 'c') : item.Reason switch
        { WatchReason.Returned => (L("Back again"), 'q'), WatchReason.Moved => (L("New IP"), 's'), _ => watch.Known.ContainsKey(item.Mac) ? (L("Known"), 'q') : (L("New"), 's') };
    public string Tag => Label.Text;
    public Visibility IsStrong => Look.When(Label.Kind == 's');
    public Visibility IsCaution => Look.When(Label.Kind == 'c');
    public Visibility IsQuiet => Look.When(Label.Kind == 'q');
    public string Detail { get; } = string.Join("  ·  ", new[] { watch.DeviceFor(item.Mac)?.Kind is { } k && k != Device.UnknownKind ? k : null, item.LocalIp is { } l ? L($"also {l}") : null, item.Vendor ?? L("Private address"), item.Mac, watch.IsUncertain(item) ? L("may have been there for longer") : null, L($"since {item.FirstSeen:T}") }.OfType<string>());
    public bool IsBusy { get; } = watch.Identifying.Contains(item.Mac);
    public string Ip => item.Ip?.ToString() ?? L("No IP address yet");
    public Visibility HasIp => Look.When(item.Ip is not null);
    public Visibility HasAction => Look.When(item.Ip is not null && (item.IsForeign || device?.PrimaryPort is not null));
    public string ActionText => item.IsForeign ? L("Connect") : L("Open");
    public void Copy() => model.Copy(Ip);
    public void Act() { if (item is { IsForeign: true, Ip: { } ip }) connect(ip); else if (device is not null) model.Open(device); }
    public override string ToString() => $"{Tag}, {Name}, {Ip}, {Detail}";
}

public sealed partial class WatchView : UserControl
{
    public AppModel Model = null!;
    WatchModel watch = null!;
    string state = ""; bool isSyncing;
    bool IsPlugIn => watch.Mode == WatchMode.PlugIn;
    public WatchView() => InitializeComponent();

    public void Setup(WatchModel w)
    {
        watch = w;
        IntroIcon.Glyph = IsPlugIn ? "\uE88E" : "\uE774";
        IntroTitle.Text = IsPlugIn ? L("Connect a Device and Find It") : L("Find Devices with a Foreign IP Address");
        IntroText.Text = IsPlugIn ? L("Start watching first, then connect the device. Only newly connected devices appear here.")
            : L("Finds devices on the same cable or Wi-Fi whose fixed IP address does not match your network, such as a camera at 192.168.1.108.");
        FindForeign.Visibility = FindForeignHint.Visibility = Look.When(IsPlugIn); ExtraPanel.Visibility = Look.When(!IsPlugIn);
        FindForeign.IsChecked = Model.Options.PlugInFindsForeign; Listens.IsChecked = Model.Options.Listens; ExtraRange.Text = Model.Options.ExtraForeignRange;
        StartButton.Content = IsPlugIn ? L("Start Watching") : L("Start Search");
        FindForeign.Click += (_, _) => Model.SetOptions(Model.Options with { PlugInFindsForeign = FindForeign.IsChecked == true });
        Listens.Click += (_, _) => Model.SetOptions(Model.Options with { Listens = Listens.IsChecked == true });
        ExtraRange.TextChanged += (_, _) => { if (!IsPlugIn) Model.SetOptions(Model.Options with { ExtraForeignRange = ExtraRange.Text.Trim() }); };
        StartButton.Click += (_, _) => Go();
        EndButton.Click += (_, _) => { if (watch.IsRunning) watch.Stop(); else Go(); };
        List.SelectionChanged += (_, _) => { if (isSyncing) return; watch.Selection = (List.SelectedItem as WatchRow)?.Item.Mac; Model.Notify(); };
        KeyDown += (_, e) => { if (e.Key == Windows.System.VirtualKey.Escape && watch.IsRunning) { e.Handled = true; watch.Stop(); } };
    }

    void Go() => watch.Start(!IsPlugIn || FindForeign.IsChecked == true, Listens.IsChecked == true, IsPlugIn ? "" : ExtraRange.Text);

    public void Refresh()
    {
        var running = watch.IsRunning; var showsResults = running || watch.HasRun && watch.Items.Count > 0;
        Intro.Visibility = Look.When(!showsResults); Results.Visibility = Look.When(showsResults);
        // Both pages share the setting for listening.
        Listens.IsChecked = Model.Options.Listens;
        StartButton.IsEnabled = !Model.IsScanning && watch.Candidates.Count > 0;
        Via.Text = watch.Candidates is [var a, ..] ? L($"Using {a.Name} ({a.Network})") : L("Choose one of this PC’s network adapters above.");
        if (!showsResults) return;

        EndButton.Content = running ? L("End") : L("Restart"); EndButton.IsEnabled = running || !Model.IsScanning;
        var probing = watch.Phase == WatchPhase.Watching && watch.Probing is not null;
        // The Newly Connected mode records the foreign addresses first as well, which takes longest.
        var preparingProbe = watch.Phase == WatchPhase.Preparing && watch.Probing is not null;
        Ring.Visibility = Look.When(watch.Phase is WatchPhase.Preparing or WatchPhase.Authorizing && !preparingProbe); Ring.IsActive = Ring.Visibility == Visibility.Visible;
        Probe.Visibility = Look.When(probing || preparingProbe); Probe.Value = watch.Probing ?? 0;
        Dot.Visibility = Look.When(watch.Phase == WatchPhase.Watching && !probing);
        State.Text = watch.Phase switch
        {
            WatchPhase.Idle => L("Ended"), WatchPhase.Authorizing => L("Waiting for access"), WatchPhase.Preparing => IsPlugIn ? L("Recording the devices already present") : L("Searching"),
            _ => probing ? L("Searching common factory networks") : IsPlugIn ? L($"Ready, connect the device now. {watch.KnownCount} existing devices are hidden.") : L("Factory networks searched, still searching")
        };

        var sorted = watch.Sorted;
        var next = string.Join('\n', sorted.Select(i => new WatchRow(watch, i, Model, _ => { }) is var r ? $"{r}{r.IsBusy}{r.HasAction}" : ""));
        isSyncing = true;
        if (next != state)
        {
            state = next;
            List<WatchRow> rows = [.. sorted.Select(i => new WatchRow(watch, i, Model, Connect))], first = [.. rows.Where(r => r.Item.LocalIp is null)], second = [.. rows.Where(r => r.Item.LocalIp is not null)];
            Grouped.Source = new List<Group<WatchRow>> { new(IsPlugIn ? L($"Found: {first.Count}") : L($"Found only at a foreign IP address: {first.Count}"), first), new(L($"Second address of known devices: {second.Count}"), second) }.Where(g => g.Count > 0).ToList();
            List.ItemsSource = Grouped.View; List.SelectedItem = null;
        }
        if ((List.SelectedItem as WatchRow)?.Item.Mac != watch.Selection) List.SelectedItem = Grouped.View?.OfType<WatchRow>().FirstOrDefault(r => r.Item.Mac == watch.Selection);
        isSyncing = false;

        Empty.Visibility = Look.When(sorted.Count == 0);
        void Say(string glyph, string title, string text) { EmptyIcon.Glyph = glyph; EmptyTitle.Text = title; EmptyText.Text = text; }
        if (watch.Phase == WatchPhase.Authorizing) Say("\uE72E", L("Confirm Access"), L("Windows protects access to network packets and asks for administrator rights."));
        else if (watch.Phase == WatchPhase.Preparing && IsPlugIn) Say("\uE916", L("Do Not Connect Yet"), preparingProbe || FindForeign.IsChecked == true ? L("The devices already present are being recorded, including those with a foreign address. This takes about a minute.") : L("The devices already present are being recorded. This takes a few seconds."));
        else if (IsPlugIn) Say("\uE88E", L("Connect the Device Now"), L("It appears here as soon as it shows up on the network. On Wi-Fi this can take half a minute after power-on."));
        else if (probing || watch.Phase == WatchPhase.Preparing) Say("\uE968", L("Searching"), L("Devices appear as soon as they respond."));
        else Say("\uE73E", L("No Device with a Foreign IP Address Found"), L("Restart the device you are looking for while the search is running. Many devices announce themselves at power-on."));
    }

    // MARK: Connect

    /// The PC temporarily needs a second address in the device's network. The app does not change that itself.
    async void Connect(IPv4 ip)
    {
        var t = new TemporaryAddress(ip, watch.Adapter?.Interface ?? "Ethernet", watch.Items.Select(i => i.Ip).OfType<IPv4>().ToHashSet());
        static TextBlock Text(string text, string style = "BodyTextBlockStyle") => new() { Text = text, Style = Look.Style(style), TextWrapping = TextWrapping.Wrap };
        StackPanel Step(string title, string command)
        {
            var copy = new Button { Content = L("Copy"), VerticalAlignment = VerticalAlignment.Top }; copy.Click += (_, _) => Model.Copy(command, L("Command copied")); AutomationProperties.SetName(copy, L($"{title}, copy command")); Grid.SetColumn(copy, 1);
            var code = new TextBlock { Text = command, FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontSize = 12, TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true, VerticalAlignment = VerticalAlignment.Center };
            return new StackPanel { Spacing = 6, Children = { Text(title, "BodyStrongTextBlockStyle"), new Border { Style = Look.Style("Card"), Padding = new(12, 8, 8, 8), Child = new Grid { ColumnSpacing = 12, ColumnDefinitions = { new() { Width = new(1, GridUnitType.Star) }, new() { Width = GridLength.Auto } }, Children = { code, copy } } } } };
        }
        var terminal = new Button { Content = L("Open PowerShell as Administrator") };
        terminal.Click += (_, _) => { try { Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe")) { UseShellExecute = true, Verb = "runas" })?.Dispose(); } catch (System.ComponentModel.Win32Exception) { } };
        var open = new HyperlinkButton { Content = L($"Open http://{ip}"), NavigateUri = new($"http://{ip}"), Padding = new(0) };
        var content = new StackPanel { Spacing = 14, Children =
        {
            Text(L("Your PC is on a different network. With a second, temporary address you can reach the device. Enter the commands in a PowerShell window with administrator rights.")), terminal,
            Step(L($"1. Add address {t.Address}"), t.Add), new StackPanel { Spacing = 6, Children = { Text(L("2. Open and reconfigure the device"), "BodyStrongTextBlockStyle"), open } }, Step(L("3. Remove the address again"), t.Remove),
            Text(L("The second address is also gone after restarting the PC."), "SecondaryCaption")
        } };
        void Warn(string text) => content.Children.Add(new InfoBar { IsOpen = true, IsClosable = false, Severity = InfoBarSeverity.Warning, Message = text });
        if (watch.Items.Count(i => i.Ip == ip) > 1) Warn(L("Several devices use this address. Only one of them can be reached, so disconnect the others first."));
        if (Model.Adapters.FirstOrDefault(a => !a.IsLocal && a.Network.Contains(ip)) is { } vpn) Warn(L($"The same addresses also exist behind Tailscale or a VPN ({vpn.Network}, {vpn.Note}). Disconnect it first, otherwise you may reach the wrong device."));
        await MainWindow.Current.Present(new ContentDialog { Title = L($"Reach {ip}"), CloseButtonText = L("Close"), Content = new ScrollViewer { Content = content, Padding = new(0, 0, 14, 0) } });
    }
}
