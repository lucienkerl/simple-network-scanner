using Microsoft.UI.Dispatching;

namespace Netzwerkscanner;

public enum WatchPhase { Idle, Authorizing, Preparing, Watching }

/// Ein Durchgang des Einsteck-Modus oder der Suche nach fremden IP-Adressen. Läuft nur, solange die Seite offen ist.
public sealed class WatchModel(WatchMode mode, AppModel app)
{
    /// Vergisst man das Stoppen, endet die Beobachtung von selbst.
    static readonly TimeSpan Limit = TimeSpan.FromMinutes(15);

    public WatchMode Mode => mode;
    public WatchPhase Phase { get; private set; }
    public IReadOnlyList<WatchItem> Items { get; private set; } = [];
    readonly Dictionary<string, Device> devices = [];
    /// Schon in einem früheren Scan gesehen, mit Datum.
    public Dictionary<string, DateTime> Known { get; } = [];
    public HashSet<string> Identifying { get; } = [];
    public int KnownCount { get; private set; }
    public double? Probing { get; private set; }
    public NetworkAdapter? Adapter { get; private set; }
    public DateTime? End { get; private set; }
    public bool HasRun { get; private set; }
    public string? Selection;

    CancellationTokenSource? cancel;
    int run;
    readonly Dictionary<string, (IPv4 Ip, int Count)> attempts = [];

    public bool IsRunning => Phase != WatchPhase.Idle;
    public List<NetworkAdapter> Candidates => [.. app.Adapters.Where(a => app.SelectedAdapters.Contains(a.Id) && a.Group == AdapterGroup.Pc)];

    /// Unbekannte Geräte zuerst, darin die neuesten oben.
    public List<WatchItem> Sorted => [.. Items.OrderBy(i => i.Reason == WatchReason.Returned || i.LocalIp is not null ? 2 : Known.ContainsKey(i.Mac) || IsUncertain(i) ? 1 : 0).ThenByDescending(i => i.FirstSeen).ThenBy(i => i.Mac)];
    /// Fremde Adresse ohne Anmeldung im Netz: vielleicht schon länger da.
    public bool IsUncertain(WatchItem i) => mode == WatchMode.PlugIn && i.IsForeign && !i.HasAnnounced;

    public async void Start(bool foreign, bool listens, string extraText = "")
    {
        if (IsRunning || app.IsScanning) return;
        var adapters = Candidates;
        if (adapters.Count == 0) { app.Fail("Wähle oben einen Netzwerkadapter dieses PCs aus. Hinter Tailscale lassen sich angeschlossene Geräte nicht beobachten.", "Kein passender Adapter"); return; }
        var extra = new IntervalSet();
        if (!string.IsNullOrWhiteSpace(extraText))
        {
            try { extra = InputParser.Addresses(extraText); } catch (InputError e) { app.Fail(e.Message); return; }
            if (extra.Count > 4096) { app.Fail("Zusätzlich sind höchstens 4.096 Adressen möglich."); return; }
        }
        var id = ++run;
        Items = []; devices.Clear(); Known.Clear(); Identifying.Clear(); attempts.Clear(); Selection = null; Probing = null; End = null; Adapter = adapters[0];
        PacketListener? listener = null;
        if (listens)
        {
            Phase = WatchPhase.Authorizing; app.Notify();
            try { listener = await PacketListener.Start(Environment.ProcessPath!); }
            catch (PacketListener.Failure e)
            {
                if (id != run) return;
                Phase = WatchPhase.Idle; app.Notify();
                if (!e.IsCancelled) app.Fail(e.Message, "Mithören nicht möglich");
                return;
            }
            if (id != run) { listener.Dispose(); return; }
        }
        using var stop = cancel = new CancellationTokenSource(Limit);
        Phase = WatchPhase.Preparing; HasRun = true; End = DateTime.Now + Limit; app.Notify();
        var watcher = new Watcher(mode, adapters, foreign, listener, extra, [.. app.ForeignMacs], stop.Token, e => app.Post(() => Handle(e, id)));
        try { await Task.Run(watcher.Run); }
        catch (Exception e) { App.Log(e); if (id == run) app.Fail(e.Message, "Beobachtung fehlgeschlagen"); }
        listener?.Dispose();
        if (id != run) return;
        var timedOut = stop.IsCancellationRequested;
        Stop();
        if (timedOut) app.Show("Nach 15 Minuten automatisch beendet");
    }

    public void Stop()
    {
        if (!IsRunning) return;
        run++;
        try { cancel?.Cancel(); } catch (ObjectDisposedException) { }
        cancel = null; Phase = WatchPhase.Idle; Probing = null; End = null; Identifying.Clear();
        app.Notify();
    }

    void Handle(WatchEvent e, int id)
    {
        if (id != run || !IsRunning) return;
        switch (e)
        {
            case WatchEvent.Ready r: if (mode == WatchMode.PlugIn || Phase != WatchPhase.Watching) { KnownCount = r.Known; Phase = WatchPhase.Watching; } break;
            case WatchEvent.Probing p: Probing = p.Value; if (mode == WatchMode.Foreign) Phase = WatchPhase.Watching; break;
            case WatchEvent.Failed f: Stop(); app.Fail(f.Text, "Mithören beendet"); break;
            case WatchEvent.Changed c:
                Items = c.Items;
                app.ForeignMacs.UnionWith(c.Items.Where(i => i.IsForeign).Select(i => i.Mac));
                foreach (var item in c.Items.Where(i => !i.IsForeign))
                    if (item.Ip is { } ip && !(attempts.TryGetValue(item.Mac, out var a) && a.Ip == ip)) { attempts[item.Mac] = (ip, 0); Identify(item.Mac, ip, id); }
                break;
        }
        app.Notify();
    }

    /// Untersucht nur dieses eine Gerät mit denselben Mitteln wie ein normaler Scan.
    async void Identify(string mac, IPv4 ip, int id)
    {
        bool Current() => run == id && attempts.TryGetValue(mac, out var a) && a.Ip == ip;
        var addresses = new IntervalSet(new Interval(ip.Raw, ip.Raw)); var stop = cancel?.Token ?? default;
        // Direkt nach dem Einschalten laufen die Dienste oft noch nicht, deshalb bis zu drei Versuche.
        for (var attempt = 0; attempt < 3; attempt++)
        {
            Identifying.Add(mac); app.Notify();
            Device? found = null;
            try { var config = new ScanConfiguration(addresses, Candidates, [.. app.PortEntries.Select(p => p.Copy())]); found = (await Task.Run(() => new ScanEngine(config, stop, _ => { }).Run())).FirstOrDefault(); }
            catch (Exception e) { App.Log(e); }
            if (!Current()) return;
            Identifying.Remove(mac);
            if (found is not null && found.Mac == mac)
            {
                if (!Known.ContainsKey(mac) && !devices.ContainsKey(mac) && app.History.Known(found) is { } old) Known[mac] = old.LastSeen;
                devices[mac] = app.Absorb(found, addresses);
                if (Selection is null && !Known.ContainsKey(mac)) Selection = mac;
            }
            app.Notify();
            if (devices.TryGetValue(mac, out var d) && d.Ports.Count > 0) return;
            await Task.Delay(10_000);
            if (!Current()) return;
        }
    }

    public void Update(Device d) { if (d.Mac is { } mac && devices.TryGetValue(mac, out var old) && old.Ip == d.Ip) { devices[mac] = d; app.Notify(); } }
    public Device? DeviceFor(string? mac) => mac is null || !devices.TryGetValue(mac, out var d) ? null : app.Devices.TryGetValue(d.Ip, out var shown) && shown.Mac == mac ? shown : d;

    public string Name(WatchItem item)
    {
        if (DeviceFor(item.Mac) is { } d && app.Name(d) is var name && (name != Device.UnknownKind || item.HostName is null)) return name;
        var old = app.History.Known(item.Mac);
        return old?.CustomName ?? old?.FoundName ?? item.HostName ?? (item.Vendor is { } v ? $"{v}-Gerät" : Device.UnknownKind);
    }
}
