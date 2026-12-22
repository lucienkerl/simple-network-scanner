using System.Diagnostics;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Media;

namespace Netzwerkscanner;

public sealed class WatchRow(WatchModel watch, WatchItem item, AppModel model, Action<IPv4> connect)
{
    readonly Device? device = watch.DeviceFor(item.Mac);
    public WatchItem Item => item;
    public string Icon => Glyph.For(device);
    public string Name { get; } = watch.Name(item);
    (string Text, char Kind) Label => item.LocalIp is not null ? ("Zweitadresse", 'q') : item.IsLinkLocal ? ("Ohne DHCP", 'c') : item.IsForeign ? ("Fremde IP", 'c') : item.Reason switch
        { WatchReason.Returned => ("Wieder da", 'q'), WatchReason.Moved => ("Neue IP", 's'), _ => watch.Known.ContainsKey(item.Mac) ? ("Bekannt", 'q') : ("Neu", 's') };
    public string Tag => Label.Text;
    public Visibility IsStrong => Look.When(Label.Kind == 's');
    public Visibility IsCaution => Look.When(Label.Kind == 'c');
    public Visibility IsQuiet => Look.When(Label.Kind == 'q');
    public string Detail { get; } = string.Join("  ·  ", new[] { watch.DeviceFor(item.Mac)?.Kind is { } k && k != Device.UnknownKind ? k : null, item.LocalIp is { } l ? $"auch {l}" : null, item.Vendor ?? "Private Adresse", item.Mac, watch.IsUncertain(item) ? "vielleicht schon länger da" : null, $"seit {item.FirstSeen:T}" }.OfType<string>());
    public bool IsBusy { get; } = watch.Identifying.Contains(item.Mac);
    public string Ip => item.Ip?.ToString() ?? "Noch keine IP-Adresse";
    public Visibility HasIp => Look.When(item.Ip is not null);
    public Visibility HasAction => Look.When(item.Ip is not null && (item.IsForeign || device?.PrimaryPort is not null));
    public string ActionText => item.IsForeign ? "Verbinden" : "Öffnen";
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
        IntroTitle.Text = IsPlugIn ? "Gerät anschließen und finden" : "Geräte mit fremder IP-Adresse finden";
        IntroText.Text = IsPlugIn ? "Starte zuerst den Einsteck-Modus und schließe danach das Gerät an. Hier erscheint nur, was neu dazukommt."
            : "Findet Geräte am selben Kabel oder WLAN, deren feste IP-Adresse nicht zu deinem Netz passt, etwa eine Kamera mit 192.168.1.108.";
        FindForeign.Visibility = FindForeignHint.Visibility = Look.When(IsPlugIn); ExtraPanel.Visibility = Look.When(!IsPlugIn);
        FindForeign.IsChecked = Model.Options.PlugInFindsForeign; Listens.IsChecked = Model.Options.Listens; ExtraRange.Text = Model.Options.ExtraForeignRange;
        StartButton.Content = IsPlugIn ? "Einsteck-Modus starten" : "Suche starten";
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
        // Beide Seiten teilen sich die Einstellung zum Mithören.
        Listens.IsChecked = Model.Options.Listens;
        StartButton.IsEnabled = !Model.IsScanning && watch.Candidates.Count > 0;
        Via.Text = watch.Candidates is [var a, ..] ? $"Über {a.Name} ({a.Network})" : "Wähle oben einen Netzwerkadapter dieses PCs aus.";
        if (!showsResults) return;

        EndButton.Content = running ? "Beenden" : "Neu starten"; EndButton.IsEnabled = running || !Model.IsScanning;
        var probing = watch.Phase == WatchPhase.Watching && watch.Probing is not null;
        // Der Einsteck-Modus erfasst zuerst auch die fremden Adressen, das dauert am längsten.
        var preparingProbe = watch.Phase == WatchPhase.Preparing && watch.Probing is not null;
        Ring.Visibility = Look.When(watch.Phase is WatchPhase.Preparing or WatchPhase.Authorizing && !preparingProbe); Ring.IsActive = Ring.Visibility == Visibility.Visible;
        Probe.Visibility = Look.When(probing || preparingProbe); Probe.Value = watch.Probing ?? 0;
        Dot.Visibility = Look.When(watch.Phase == WatchPhase.Watching && !probing);
        State.Text = watch.Phase switch
        {
            WatchPhase.Idle => "Beendet", WatchPhase.Authorizing => "Warte auf die Freigabe", WatchPhase.Preparing => IsPlugIn ? "Merke mir die vorhandenen Geräte" : "Suche läuft",
            _ => probing ? "Durchsuche übliche Werksnetze" : IsPlugIn ? $"Bereit, jetzt anschließen. {watch.KnownCount} vorhandene Geräte sind ausgeblendet." : "Werksnetze durchsucht, suche weiter"
        };

        var sorted = watch.Sorted;
        var next = string.Join('\n', sorted.Select(i => new WatchRow(watch, i, Model, _ => { }) is var r ? $"{r}{r.IsBusy}{r.HasAction}" : ""));
        isSyncing = true;
        if (next != state)
        {
            state = next;
            List<WatchRow> rows = [.. sorted.Select(i => new WatchRow(watch, i, Model, Connect))], first = [.. rows.Where(r => r.Item.LocalIp is null)], second = [.. rows.Where(r => r.Item.LocalIp is not null)];
            Grouped.Source = new List<Group<WatchRow>> { new(IsPlugIn ? $"Gefunden: {first.Count}" : $"Nur unter fremder IP-Adresse gefunden: {first.Count}", first), new($"Zweite Adresse bekannter Geräte: {second.Count}", second) }.Where(g => g.Count > 0).ToList();
            List.ItemsSource = Grouped.View; List.SelectedItem = null;
        }
        if ((List.SelectedItem as WatchRow)?.Item.Mac != watch.Selection) List.SelectedItem = Grouped.View?.OfType<WatchRow>().FirstOrDefault(r => r.Item.Mac == watch.Selection);
        isSyncing = false;

        Empty.Visibility = Look.When(sorted.Count == 0);
        void Say(string glyph, string title, string text) { EmptyIcon.Glyph = glyph; EmptyTitle.Text = title; EmptyText.Text = text; }
        if (watch.Phase == WatchPhase.Authorizing) Say("\uE72E", "Freigabe bestätigen", "Windows schützt den Zugriff auf Netzwerkpakete und fragt nach Administratorrechten.");
        else if (watch.Phase == WatchPhase.Preparing && IsPlugIn) Say("\uE916", "Noch nicht anschließen", preparingProbe || FindForeign.IsChecked == true ? "Die vorhandenen Geräte werden erfasst, auch die mit fremder Adresse. Das dauert etwa eine Minute." : "Die vorhandenen Geräte werden erfasst. Das dauert wenige Sekunden.");
        else if (IsPlugIn) Say("\uE88E", "Schließe das Gerät jetzt an", "Es erscheint hier, sobald es sich im Netz meldet. Im WLAN kann das nach dem Einschalten eine halbe Minute dauern.");
        else if (probing || watch.Phase == WatchPhase.Preparing) Say("\uE968", "Suche läuft", "Geräte erscheinen, sobald sie antworten.");
        else Say("\uE73E", "Kein Gerät mit fremder IP-Adresse gefunden", "Starte das gesuchte Gerät neu, solange die Suche läuft. Beim Einschalten melden sich viele Geräte von selbst.");
    }

    // MARK: Verbinden

    /// Der PC braucht vorübergehend eine zweite Adresse im Netz des Geräts. Die App ändert das nicht selbst.
    async void Connect(IPv4 ip)
    {
        var t = new TemporaryAddress(ip, watch.Adapter?.Interface ?? "Ethernet", watch.Items.Select(i => i.Ip).OfType<IPv4>().ToHashSet());
        static TextBlock Text(string text, string style = "BodyTextBlockStyle") => new() { Text = text, Style = Look.Style(style), TextWrapping = TextWrapping.Wrap };
        StackPanel Step(string title, string command)
        {
            var copy = new Button { Content = "Kopieren", VerticalAlignment = VerticalAlignment.Top }; copy.Click += (_, _) => Model.Copy(command, "Befehl kopiert"); AutomationProperties.SetName(copy, $"{title}, Befehl kopieren"); Grid.SetColumn(copy, 1);
            var code = new TextBlock { Text = command, FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontSize = 12, TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true, VerticalAlignment = VerticalAlignment.Center };
            return new StackPanel { Spacing = 6, Children = { Text(title, "BodyStrongTextBlockStyle"), new Border { Style = Look.Style("Card"), Padding = new(12, 8, 8, 8), Child = new Grid { ColumnSpacing = 12, ColumnDefinitions = { new() { Width = new(1, GridUnitType.Star) }, new() { Width = GridLength.Auto } }, Children = { code, copy } } } } };
        }
        var terminal = new Button { Content = "PowerShell als Administrator öffnen" };
        terminal.Click += (_, _) => { try { Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe")) { UseShellExecute = true, Verb = "runas" })?.Dispose(); } catch (System.ComponentModel.Win32Exception) { } };
        var open = new HyperlinkButton { Content = $"http://{ip} öffnen", NavigateUri = new($"http://{ip}"), Padding = new(0) };
        var content = new StackPanel { Spacing = 14, Children =
        {
            Text("Dein PC liegt in einem anderen Netz. Mit einer zweiten, vorübergehenden Adresse erreichst du das Gerät. Gib die Befehle in einer PowerShell mit Administratorrechten ein."), terminal,
            Step($"1. Adresse {t.Address} hinzufügen", t.Add), new StackPanel { Spacing = 6, Children = { Text("2. Gerät öffnen und umstellen", "BodyStrongTextBlockStyle"), open } }, Step("3. Adresse wieder entfernen", t.Remove),
            Text("Nach einem Neustart des PCs ist die zweite Adresse ebenfalls weg.", "SecondaryCaption")
        } };
        void Warn(string text) => content.Children.Add(new InfoBar { IsOpen = true, IsClosable = false, Severity = InfoBarSeverity.Warning, Message = text });
        if (watch.Items.Count(i => i.Ip == ip) > 1) Warn("Mehrere Geräte benutzen diese Adresse. Erreichbar ist dann nur eines davon, trenne die anderen vorher.");
        if (Model.Adapters.FirstOrDefault(a => !a.IsLocal && a.Network.Contains(ip)) is { } vpn) Warn($"Dieselben Adressen gibt es auch hinter Tailscale oder VPN ({vpn.Network}, {vpn.Note}). Trenne die Verbindung vorher, sonst landest du womöglich beim falschen Gerät.");
        await MainWindow.Current.Present(new ContentDialog { Title = $"{ip} erreichen", CloseButtonText = "Schließen", Content = new ScrollViewer { Content = content, Padding = new(0, 0, 14, 0) } });
    }
}
