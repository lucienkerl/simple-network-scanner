using System.Diagnostics;

namespace ScanKit;

public enum WatchMode { PlugIn, Foreign }
public enum WatchReason { New, Returned, Moved }

public sealed record WatchItem(string Mac, IPv4? Ip, WatchReason Reason, DateTime FirstSeen)
{
    public string? HostName { get; init; }
    /// Adresse liegt außerhalb des eigenen Netzes.
    public bool IsForeign { get; init; }
    /// Dasselbe Gerät ist auch unter dieser Adresse im eigenen Netz erreichbar.
    public IPv4? LocalIp { get; init; }
    /// Das Gerät hat sich gerade im Netz angemeldet. Sonst könnte es schon länger da sein und nur geschwiegen haben.
    public bool HasAnnounced { get; init; }
    public string? Vendor => Vendors.IsRandom(Mac) ? null : Vendors.Name(Mac);
    /// Selbst vergebene Adresse, weil kein DHCP-Server geantwortet hat.
    public bool IsLinkLocal => Ip?.IsLinkLocal ?? false;
}

/// Was ein einzelnes Paket über seinen Absender verrät.
/// `IsJoining`: meldet sich gerade im Netz an. `IsAnnouncing`: gibt seine eigene Adresse bekannt, üblich direkt nach dem Start.
sealed record Frame(string Mac, IPv4? Ip = null, string? HostName = null, bool IsJoining = false, bool IsAnnouncing = false);

/// Entscheidet, welches Gerät gemeldet wird. Ohne Netzwerkzugriff, damit es sich testen lässt.
sealed class WatchState(WatchMode mode, IReadOnlyList<Cidr> networks, IEnumerable<string> ignored, IEnumerable<string>? seen = null)
{
    public const int SilentRounds = 5, ProxyLimit = 8;
    readonly HashSet<string> ignored = [.. ignored];
    /// Bei einer früheren Suche schon unter fremder Adresse gesehen.
    readonly HashSet<string> earlier = [.. seen ?? []];
    readonly Dictionary<string, HashSet<IPv4>> baseline = [], foreign = [];
    readonly Dictionary<string, int> misses = [];
    readonly Dictionary<string, IPv4> local = [];
    public Dictionary<string, WatchItem> Items { get; } = [];
    public bool IsReady { get; private set; }
    public int BaselineCount => baseline.Count;
    public void Ready() => IsReady = true;
    bool IsOwn(IPv4 ip) => networks.Any(n => n.Contains(ip));
    static HashSet<IPv4> Set(Dictionary<string, HashSet<IPv4>> d, string key) => d.TryGetValue(key, out var s) ? s : d[key] = [];

    public void Observe(Frame f, DateTime? at = null)
    {
        if (ignored.Contains(f.Mac) || f.Mac == "00:00:00:00:00:00" || Vendors.IsGroup(f.Mac)) return;
        var isForeign = f.Ip is { } x && !IsOwn(x);
        Items.TryGetValue(f.Mac, out var item);
        if (f.Ip is { } own && !isForeign) { local[f.Mac] = own; if (item is { IsForeign: true }) Items[f.Mac] = item = item with { LocalIp = own }; }
        if (f.Ip is { } far && isForeign)
        {
            Set(foreign, f.Mac).Add(far);
            // Wer für viele Adressen antwortet, ist ein Router mit Proxy-ARP.
            if (foreign[f.Mac].Count > ProxyLimit) { if (item is { IsForeign: true }) Items.Remove(f.Mac); return; }
        }
        if (mode == WatchMode.Foreign && !isForeign) { if (item is not null && f.HostName is not null) Items[f.Mac] = item with { HostName = f.HostName }; return; }
        if (mode == WatchMode.PlugIn && !IsReady) { var s = Set(baseline, f.Mac); if (f.Ip is { } b) s.Add(b); return; }

        IPv4? known = isForeign && local.TryGetValue(f.Mac, out var l) ? l : null;
        if (item is not null)
        {
            if (f.HostName is not null) item = item with { HostName = f.HostName };
            if (f.IsJoining || f.IsAnnouncing) item = item with { HasAnnounced = true };
            // Eine Adresse im eigenen Netz zählt mehr als eine fremde.
            if (f.Ip is { } ip && (item.Ip is null || item.IsForeign && (!isForeign || item.IsLinkLocal))) item = item with { Ip = ip, IsForeign = isForeign, LocalIp = known };
            Items[f.Mac] = item;
            return;
        }
        var reason = WatchReason.New;
        baseline.TryGetValue(f.Mac, out var old);
        if (mode == WatchMode.PlugIn && old is not null)
        {
            // Manche Geräte melden sich beim Erneuern des WLANs neu an. Als neu gestartet gilt nur, wer auch einen Ping verpasst hat.
            if (f.IsJoining && misses.GetValueOrDefault(f.Mac, SilentRounds) > 0) reason = WatchReason.Returned;
            else if (f.Ip is { } ip && !old.Contains(ip) && !isForeign) reason = WatchReason.Moved;
            else return;
        }
        else if (f.Ip is null && !f.IsJoining) return;
        else if (mode == WatchMode.PlugIn && isForeign && earlier.Contains(f.Mac)) { if (!f.IsJoining && !f.IsAnnouncing) return; reason = WatchReason.Returned; }
        Items[f.Mac] = new(f.Mac, f.Ip ?? old?.Where(IsOwn).Select(i => (IPv4?)i).FirstOrDefault(), reason, at ?? DateTime.Now) { HostName = f.HostName, IsForeign = isForeign, LocalIp = known, HasAnnounced = f.IsJoining || f.IsAnnouncing };
    }

    /// Nach jeder Ping-Runde: Bekannte Geräte, die länger geschwiegen haben und nun antworten, waren vermutlich getrennt.
    public void EndRound(IReadOnlyDictionary<string, IPv4> answered, DateTime? at = null)
    {
        if (!IsReady) { foreach (var mac in answered.Keys) misses[mac] = 0; return; }
        foreach (var mac in baseline.Keys.Where(m => !ignored.Contains(m)))
        {
            var missed = misses.GetValueOrDefault(mac, SilentRounds);
            if (!answered.TryGetValue(mac, out var ip)) { misses[mac] = missed + 1; continue; }
            if (missed >= SilentRounds && !Items.ContainsKey(mac)) Items[mac] = new(mac, ip, WatchReason.Returned, at ?? DateTime.Now);
            misses[mac] = 0;
        }
    }
    public List<IPv4> Known => [.. baseline.Values.SelectMany(b => b).Where(IsOwn).Distinct()];
    /// Geräte aus der ARP-Tabelle, die noch auf keinen Ping geantwortet haben.
    public List<IPv4> Silent => [.. baseline.Where(b => !misses.ContainsKey(b.Key)).SelectMany(b => b.Value).Where(IsOwn)];
}

public abstract record WatchEvent
{
    public sealed record Changed(IReadOnlyList<WatchItem> Items) : WatchEvent;
    /// Vergleichsstand steht, jetzt kann das Gerät angeschlossen werden.
    public sealed record Ready(int Known) : WatchEvent;
    /// Fortschritt der aktiven Suche nach fremden Adressen, null = erster Durchgang beendet.
    public sealed record Probing(double? Value) : WatchEvent;
    public sealed record Failed(string Text) : WatchEvent;
}

/// Beobachtet das Netz bis zum Abbruch.
/// `findForeign`: durchsucht per ARP die üblichen Werksnetze. `listener`: liest zusätzlich mit, braucht Administratorrechte.
public sealed class Watcher(WatchMode mode, IReadOnlyList<NetworkAdapter> adapters, bool findForeign, PacketListener? listener, IntervalSet extra, IEnumerable<string> seen, CancellationToken cancel, Action<WatchEvent> emit)
{
    /// Übliche Werksnetze von Routern, Kameras, Steuerungen und Wechselrichtern, jeweils /24. Die häufigsten zuerst.
    public static readonly Cidr[] FactoryNetworks = [.. new[]
    {
        "192.168.1", "192.168.0", "192.168.2", "192.168.178", "10.0.0", "192.168.10", "192.168.100", "192.168.3", "192.168.4", "192.168.5", "192.168.8", "192.168.11", "192.168.12", "192.168.15", "192.168.16",
        "192.168.20", "192.168.30", "192.168.33", "192.168.49", "192.168.50", "192.168.88", "192.168.123", "192.168.127", "192.168.200", "192.168.250", "192.168.254",
        "192.0.0", "10.0.1", "10.1.1", "10.10.10", "10.10.100", "172.16.0", "172.16.1"
    }.Select(n => new Cidr(IPv4.Of(n + ".0"), 24))];

    readonly Lock gate = new();
    WatchState state = null!;
    List<WatchItem> shown = [];

    void Change(Action<WatchState> body)
    {
        lock (gate)
        {
            body(state);
            var list = state.Items.Values.OrderBy(i => i.FirstSeen).ThenBy(i => i.Mac).ToList();
            if (list.SequenceEqual(shown)) return;
            shown = list;
            emit(new WatchEvent.Changed(list));
        }
    }

    public async Task Run()
    {
        var arp = SystemNetwork.ArpTable();
        var routers = adapters.Where(a => a.Router is not null).SelectMany(a => arp.Where(n => n.Ip == a.Router && n.Index == a.Index).Select(n => n.Mac));
        state = new(mode, [.. adapters.Select(a => a.Network)], [.. SystemNetwork.OwnMacs(), .. routers], seen);
        var listening = listener?.Run(f => Change(s => s.Observe(f)), cancel) ?? Task.CompletedTask;
        var first = new TaskCompletionSource();
        var foreign = findForeign ? Task.Factory.StartNew(() => SearchForeign(first), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default) : Task.CompletedTask;
        if (!findForeign) first.SetResult();
        if (mode == WatchMode.Foreign) emit(new WatchEvent.Ready(0));
        await Sweep(first.Task);
        try { await Task.WhenAll(listening, foreign); }
        catch (PacketListener.Failure e) { if (!cancel.IsCancellationRequested) emit(new WatchEvent.Failed(e.Message)); }
    }

    // MARK: Ping und ARP im eigenen Netz

    async Task Sweep(Task foreignBaseline)
    {
        var targets = adapters.Where(a => a.Network.Hosts.Count <= 4096).SelectMany(a => new IntervalSet(a.Network.Hosts).Values.Select(v => new IPv4(v))).Distinct().ToList();
        for (var round = 0; !cancel.IsCancellationRequested; round++)
        {
            var clock = Stopwatch.StartNew(); HashSet<IPv4> answered = [];
            Task Ping(IReadOnlyCollection<IPv4> list, int wait) => SystemNetwork.PingAll(list, wait, 256, cancel, (ip, _) => { lock (answered) answered.Add(ip); }, perSecond: 250);
            // Schlafende Handys brauchen samt ARP über eine Sekunde. Bekannte Geräte dürfen deshalb länger überlegen, sonst gälten sie als „wieder da“.
            List<IPv4> known; lock (gate) known = state.Known;
            await Task.WhenAll(Ping(targets, 800), Ping(known, 2500));
            if (round == 2 && mode == WatchMode.PlugIn)
                // Im Schwall der Runden gehen einzelne Antworten verloren. Wer jetzt noch fehlt, wird gezielt gefragt, sonst gälte er später als „wieder da“.
                for (var i = 0; i < 4 && !cancel.IsCancellationRequested; i++)
                {
                    List<IPv4> open; lock (gate) open = [.. state.Silent.Where(ip => !answered.Contains(ip))];
                    if (open.Count == 0) break;
                    await Ping(open, 2000);
                }
            // Rückkehrer und neue Geräte erscheinen erst, wenn auch die fremden Adressen erfasst sind.
            if (round == 2 && mode == WatchMode.PlugIn) await foreignBaseline;
            if (cancel.IsCancellationRequested) return;
            var arp = SystemNetwork.ArpTable().Where(n => adapters.Any(a => a.Index == n.Index && a.Network.Contains(n.Ip))).DistinctBy(n => n.Ip).ToDictionary(n => n.Ip, n => n.Mac);
            Change(s =>
            {
                foreach (var (ip, mac) in arp) s.Observe(new Frame(mac, ip));
                s.EndRound(answered.Where(arp.ContainsKey).GroupBy(ip => arp[ip]).ToDictionary(g => g.Key, g => g.First()));
                if (round == 2) s.Ready();
            });
            // Die Suche nach fremden Adressen braucht den Ping nur, um Zweitadressen zu erkennen.
            if (round == 1 && mode == WatchMode.Foreign) return;
            if (round == 2) emit(new WatchEvent.Ready(state.BaselineCount));
            // Drei schnelle Runden für den Vergleichsstand, danach schonend.
            var pause = TimeSpan.FromSeconds(round < 2 ? 0 : Math.Max(3, targets.Count / 250.0)) - clock.Elapsed;
            if (pause > TimeSpan.Zero) try { await Task.Delay(pause, cancel); } catch (OperationCanceledException) { }
        }
    }

    // MARK: Fremde Adressen

    void SearchForeign(TaskCompletionSource first)
    {
        var adapter = adapters[0];
        var targets = new IntervalSet([.. extra.Ranges]).Values.Concat(FactoryNetworks.SelectMany(n => new IntervalSet(n.Hosts).Values)).Distinct()
            .Select(v => new IPv4(v)).Where(ip => !adapters.Any(a => a.Network.Contains(ip))).Select(ip => (ip, adapter.Index)).ToList();
        for (var round = 0; !cancel.IsCancellationRequested; round++)
        {
            var last = 0L;
            // Rundsendungen belegen im WLAN viel Sendezeit, deshalb dort und nach dem ersten Durchgang langsamer.
            SystemNetwork.ResolveAll(targets, adapter.IsWireless ? 400 : round == 0 ? 900 : 400, adapter.IsWireless || round > 0 ? 110 : 250, cancel, (ip, mac) => Change(s => s.Observe(new Frame(mac, ip))), round > 0 ? null : n =>
            {
                var now = Environment.TickCount64; var before = Interlocked.Read(ref last);
                if (now - before > 200 && Interlocked.CompareExchange(ref last, now, before) == before) emit(new WatchEvent.Probing((double)n / targets.Count));
            });
            if (round == 0) { first.TrySetResult(); emit(new WatchEvent.Probing(null)); }
            cancel.WaitHandle.WaitOne(5000);
        }
        first.TrySetResult();
    }
}

/// Vorschlag, wie der PC ein Gerät mit fremder Adresse vorübergehend erreicht.
public sealed class TemporaryAddress
{
    public IPv4 Address { get; }
    public Cidr Network { get; }
    readonly string adapter;
    public TemporaryAddress(IPv4 ip, string adapter, IReadOnlySet<IPv4> taken)
    {
        this.adapter = adapter;
        Network = new Cidr(ip, ip.IsLinkLocal ? 16 : 24);
        var start = ip.Raw & 0xFFFFFF00;
        Address = Enumerable.Range(1, 239).Reverse().Select(i => new IPv4(start | (uint)i)).First(a => a != ip && !taken.Contains(a));
    }
    IPv4 Mask => new(Cidr.Mask(Network.Prefix));
    /// Der erste Teil lässt DHCP eingeschaltet, sonst verlöre der PC seine normale Adresse. „active“ gilt nur bis zum Neustart.
    public string Add => $"netsh interface ipv4 set interface \"{adapter}\" dhcpstaticipcoexistence=enabled store=active; netsh interface ipv4 add address \"{adapter}\" {Address} {Mask} store=active skipassource=true";
    public string Remove => $"netsh interface ipv4 delete address \"{adapter}\" {Address} store=active";
}
