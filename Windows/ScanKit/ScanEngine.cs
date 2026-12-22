using System.Text.RegularExpressions;

namespace ScanKit;

public sealed record ScanConfiguration(IntervalSet Addresses, IReadOnlyList<NetworkAdapter> Adapters, IReadOnlyList<PortEntry> Ports)
{
    public IntervalSet ExtraPorts { get; init; } = new();
    /// Networks whose subnet router should be queried over SSH.
    public IReadOnlyList<RemoteSite> Sites { get; init; } = [];
    internal string[] SshOptions { get; init; } = [];
    public IntervalSet AllPorts => Ports.Where(p => p.Enabled).Select(p => p.Parsed).Where(p => p is not null).Aggregate(ExtraPorts, (a, b) => a.Union(b!));
}

public abstract record ScanEvent
{
    public sealed record Progress(double Value, string Text) : ScanEvent;
    public sealed record Found(Device Device) : ScanEvent;
    /// The scan continues, but a router could not be queried.
    public sealed record SiteFailed(string Text) : ScanEvent;
}

/// Performs exactly one scan.
public sealed class ScanEngine(ScanConfiguration config, CancellationToken cancel, Action<ScanEvent> emit)
{
    readonly Lock gate = new();
    readonly Dictionary<IPv4, Device> devices = [];
    readonly Dictionary<IPv4, Findings> findings = [];
    readonly Dictionary<IPv4, string> routerMacs = [];

    NetworkAdapter? AdapterFor(IPv4 ip) => config.Adapters.FirstOrDefault(a => a.Network.Contains(ip));

    void Update(IPv4 ip, Action<Device>? change = null)
    {
        Device d;
        lock (gate)
        {
            if (!devices.TryGetValue(ip, out var old))
            {
                var a = AdapterFor(ip);
                // The network is preliminary, so that custom names appear during the scan. Finish sets the final value.
                old = new Device(ip) { Adapter = a?.Name ?? L("Automatic"), Network = NetworkOf(ip, a) };
            }
            devices[ip] = d = old.With(change ?? (_ => { }));
        }
        emit(new ScanEvent.Found(d));
    }

    bool Has(IPv4 ip) { lock (gate) return devices.ContainsKey(ip); }
    List<Device> Sorted() { lock (gate) return [.. devices.Values.OrderBy(d => d.Ip)]; }
    void Report(double value, string text) => emit(new ScanEvent.Progress(value, text));

    void ReadRouters()
    {
        var arp = SystemNetwork.ArpTable();
        lock (gate) foreach (var a in config.Adapters) if (a is { IsLocal: true, Router: { } r } && arp.Where(n => n.Ip == r && n.Index == a.Index).Select(n => n.Mac).FirstOrDefault() is { } mac) routerMacs[r] = mac;
    }
    string NetworkOf(IPv4 ip, NetworkAdapter? a) => a is not { IsLocal: true } ? $"vpn {a?.Network ?? new Cidr(ip, 24)}" : a.Router is { } r && routerMacs.TryGetValue(r, out var mac) ? $"{mac} {a.Network}" : a.Network.ToString();

    public async Task<List<Device>> Run()
    {
        ReadRouters();
        var targets = config.Addresses.Values.Select(v => new IPv4(v)).ToList();
        var local = targets.Where(ip => AdapterFor(ip)?.IsLocal ?? false).ToHashSet();
        var used = targets.Select(AdapterFor).Where(a => a is not null).Select(a => a!).Distinct().ToList();
        foreach (var a in config.Adapters) if (a.Address is { } own && config.Addresses.Contains(own.Raw)) Update(own, d => { if (a.Mac is { } mac) d.SetMac(mac); d.Names[NameSource.Own] = System.Net.Dns.GetHostName(); });

        // 1. Bonjour and UPnP run in parallel with ping.
        Dictionary<IPv4, BonjourInfo> bonjour = []; Dictionary<IPv4, string> upnp = [];
        void Merge<T>(Dictionary<IPv4, T> into, Dictionary<IPv4, T> from) { lock (gate) foreach (var (ip, v) in from) into.TryAdd(ip, v); }
        static Task Long(Action work) => Task.Factory.StartNew(work, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        List<Task> multicast = [];
        foreach (var a in used.Where(a => a.IsLocal))
        {
            multicast.Add(Long(() => { using var link = LocalLink.Open(a); if (link is not null) Merge(bonjour, Multicast.Bonjour(link, 4.5, cancel)); }));
            multicast.Add(Long(() => { using var link = LocalLink.Open(a); if (link is not null) Merge(upnp, Multicast.Ssdp(link, 3.5, cancel)); }));
        }
        // Subnet routers see MAC addresses and Bonjour, which do not get through the VPN.
        List<Cidr> complete = []; List<RemoteRouter.Neighbor> neighbors = []; Dictionary<IPv4, string> routerNames = [];
        foreach (var site in config.Sites.Where(s => used.Any(a => !a.IsLocal && a.Network == s.Network)))
            multicast.Add(Long(() =>
            {
                try
                {
                    var hosts = site.Network.Hosts;
                    var ranges = config.Addresses.Ranges.Where(r => r.Low <= hosts.High && r.High >= hosts.Low).Select(r => new Interval(Math.Max(r.Low, hosts.Low), Math.Min(r.High, hosts.High))).ToList();
                    var count = ranges.Sum(r => r.Count);
                    if (count > 1024) throw new RemoteFailure(L("At most 1,024 addresses at a time are possible via the router."));
                    using var router = new RemoteRouter(site, ranges, config.SshOptions);
                    List<Task> inner = [];
                    if (router.Connect(cancel))
                    {
                        inner.Add(Long(() => Merge(bonjour, Multicast.Bonjour(router.Link(0), 5, cancel))));
                        inner.Add(Long(() => Merge(upnp, Multicast.Ssdp(router.Link(1), 4, cancel))));
                    }
                    var table = router.NeighborTable(cancel, 15 + count / 32.0);
                    Task.WaitAll([.. inner]);
                    if (cancel.IsCancellationRequested) return;
                    if (table is null) throw new RemoteFailure(L("The connection to the router was lost."));
                    lock (gate) { neighbors.AddRange(table); complete.Add(site.Network); if (router.HostName is { } name) foreach (var ip in router.OwnAddresses) routerNames[ip] = name; }
                }
                catch (OperationCanceledException) { }
                catch (RemoteFailure e) { emit(new ScanEvent.SiteFailed($"{site.Network}: {e.Message}")); }
            }));

        Report(0, L("Looking for devices"));
        // 2. ARP also finds devices that block ping.
        // Locally, only devices that answered are pinged afterwards. Any other ping would trigger another ARP broadcast.
        var arpFirst = local.Count is > 0 and <= 4096;
        await Task.WhenAll(arpFirst ? ResolveLocal(local) : Task.CompletedTask, Ping(arpFirst ? targets.Where(ip => !local.Contains(ip)).ToList() : targets, 1500, true));
        if (arpFirst) await Ping(local.Where(Has).ToList(), 1000, false);
        ReadRouters(); ReadArp(local);
        if (cancel.IsCancellationRequested) { await Task.WhenAll(multicast); return Finish(); }

        // 3. Routed networks have no ARP, TCP attempts help there.
        if (config.Sites.Count > 0)
        {
            Report(0.3, L("Querying subnet routers"));
            await Task.WhenAll(multicast);
            foreach (var n in neighbors) if (config.Addresses.Contains(n.Ip.Raw) && (n.IsReachable || Has(n.Ip))) Update(n.Ip, d => d.SetMac(n.Mac));
            foreach (var (ip, name) in routerNames) if (config.Addresses.Contains(ip.Raw)) Update(ip, d => d.Names[NameSource.Device] = name);
        }
        // Where the router answered, the device list is already complete.
        var remote = targets.Where(ip => !local.Contains(ip) && !Has(ip) && !complete.Any(c => c.Contains(ip))).ToList();
        if (remote.Count > 0 && !cancel.IsCancellationRequested) await DiscoverRemote(remote);
        await Task.WhenAll(multicast);
        foreach (var (ip, info) in bonjour)
            if (config.Addresses.Contains(ip.Raw)) { Update(ip, d => { if (info.Host is { } host && !IsOpaque(host)) d.Names[NameSource.Mdns] = host; }); findings[ip] = new() { Bonjour = info }; }
        foreach (var ip in upnp.Keys) if (config.Addresses.Contains(ip.Raw)) Update(ip);
        ReadArp(local);
        if (cancel.IsCancellationRequested) return Finish();

        // 4. Ports of all devices found.
        await ScanPorts();
        if (cancel.IsCancellationRequested) return Finish();
        // 5. Names and device type.
        await Enrich(upnp);
        ReadArp(local);
        return Finish();
    }

    List<Device> Finish()
    {
        ReadRouters();
        foreach (var d in Sorted()) Update(d.Ip, x => { x.Network = NetworkOf(d.Ip, AdapterFor(d.Ip)); Classifier.Apply(findings.GetValueOrDefault(d.Ip) ?? new(), x); });
        return Sorted();
    }

    // MARK: Steps

    Task ResolveLocal(HashSet<IPv4> local) => Task.Run(() =>
    {
        // Sleeping Wi-Fi devices miss individual broadcasts, the second pass catches them.
        const int rounds = 2; var done = 0;
        for (var round = 0; round < rounds && !cancel.IsCancellationRequested; round++)
        {
            var list = local.Where(ip => !Resolved(ip)).Order().Select(ip => (ip, AdapterFor(ip)!.Index)).ToList();
            SystemNetwork.ResolveAll(list, 1024, 250, cancel, (ip, mac) => Update(ip, d => { d.SetMac(mac); d.InArp = true; }),
                _ => { if (Interlocked.Increment(ref done) is var n && n % 32 == 0) Report(0.3 * Math.Min(1, n / (double)(local.Count * rounds)), L("Looking for devices")); });
        }
        bool Resolved(IPv4 ip) { lock (gate) return devices.TryGetValue(ip, out var d) && d.InArp; }
    });

    async Task Ping(List<IPv4> targets, int timeout, bool report)
    {
        HashSet<IPv4> answered = []; var sent = 0; const int rounds = 3; var total = (double)targets.Count * rounds;
        for (var round = 0; round < rounds && !cancel.IsCancellationRequested; round++)
            await SystemNetwork.PingAll(targets.Where(ip => !answered.Contains(ip)).ToList(), timeout, 256, cancel, (ip, latency) =>
            {
                lock (gate) answered.Add(ip);
                Update(ip, d => { d.AnsweredPing = true; d.Latency = latency; });
            }, () => { if (Interlocked.Increment(ref sent) % 64 == 0 && report) Report(0.3 * Math.Min(1, sent / total), L("Looking for devices")); });
    }

    void ReadArp(HashSet<IPv4> local)
    {
        foreach (var n in SystemNetwork.ArpTable())
        {
            if (!local.Contains(n.Ip) || AdapterFor(n.Ip)?.Index != n.Index) continue;
            // Old table entries are not a sign of life, they only complete devices already found.
            bool isMissing; lock (gate) isMissing = devices.TryGetValue(n.Ip, out var d) ? d.Mac is null || !d.InArp : local.Count > 4096;
            if (isMissing) Update(n.Ip, d => { d.SetMac(n.Mac); d.InArp = true; });
        }
    }

    async Task DiscoverRemote(List<IPv4> targets)
    {
        int[] ports = [443, 80, 22, 502, 445, 53, 8006, 3389];
        HashSet<IPv4> refused = [], open = []; var total = targets.Count * ports.Length;
        await TcpScanner.Run(total, i => new(targets[i % targets.Count], ports[i / targets.Count], AdapterFor(targets[i % targets.Count])?.Index), 256, 1.5, cancel,
            n => { if (n % 64 == 0) Report(0.3 + 0.2 * n / total, L("Looking for devices that ignore ping")); }, (p, r, time) =>
            {
                if (r == ProbeResult.Open) { if (open.Add(p.Ip)) Update(p.Ip, d => d.Latency ??= time); } else if (r == ProbeResult.Refused) refused.Add(p.Ip);
            });
        // If almost every address refuses, a router is answering on their behalf. That is not a sign of life.
        if (targets.Count < 16 || refused.Count < targets.Count * 0.6) foreach (var ip in refused.Except(open)) Update(ip);
    }

    async Task ScanPorts()
    {
        var ips = Sorted().Select(d => d.Ip).ToList(); var ports = config.AllPorts.Values.Select(v => (int)v).ToList();
        if (ips.Count == 0 || ports.Count == 0) return;
        var isLocal = ips.All(ip => AdapterFor(ip)?.IsLocal ?? false); var total = ips.Count * ports.Count;
        // Port by port across all devices, so that each device gets only a few requests at a time.
        await TcpScanner.Run(total, i => new(ips[i % ips.Count], ports[i / ips.Count], AdapterFor(ips[i % ips.Count])?.Index), isLocal ? Math.Min(160, ips.Count * 8) : 128, isLocal ? 1.2 : 2.5, cancel,
            n => { if (n % 32 == 0) Report(0.5 + 0.25 * n / total, L($"Checking {ports.Count} ports on {ips.Count} devices")); }, (p, r, _) =>
            {
                if (r != ProbeResult.Open) return;
                var entry = config.Ports.FirstOrDefault(e => e.Enabled && e.Parsed?.Contains((uint)p.Port) == true);
                Update(p.Ip, d => d.Ports = [.. d.Ports.Append(new((ushort)p.Port, entry?.Name ?? $"Port {p.Port}", entry?.OpenWith ?? OpenWith.None)).OrderBy(x => x.Number)]);
            });
    }

    async Task Enrich(Dictionary<IPv4, string> upnp)
    {
        var list = Sorted(); var routers = config.Adapters.Select(a => a.Router).Where(r => r is not null).ToHashSet(); var withDns = list.Where(d => d.Has(53)).Select(d => d.Ip).ToList(); var done = 0;
        await Parallel.ForEachAsync(list, new ParallelOptions { MaxDegreeOfParallelism = 48 }, async (device, _) =>
        {
            if (cancel.IsCancellationRequested) return;
            var ip = device.Ip; var adapter = AdapterFor(ip); var nic = adapter?.Index;
            Findings f; lock (gate) f = findings.GetValueOrDefault(ip) ?? new();
            f.IsRouter = routers.Contains(ip);

            // Responsible DNS server: first the router, then devices in the same network with port 53 open.
            var net = adapter?.Network ?? new Cidr(ip, 24);
            IEnumerable<IPv4> first = adapter?.Router is { } router ? [router] : [];
            async Task<string?> Dns()
            {
                foreach (var server in first.Concat(withDns.Where(net.Contains)).Distinct().Take(3))
                {
                    var query = DnsMessage.Query([(DnsMessage.ReverseName(ip), DnsMessage.PTR)], (ushort)Random.Shared.Next(1, 65_536), recursion: true);
                    if (await Net.Query(server, 53, nic, query, 1.5) is { Length: > 2 } reply && reply[0] == query[0] && reply[1] == query[1] && DnsMessage.Parse(reply).Select(r => r.Ptr).FirstOrDefault(p => p is not null) is { } name) return name.Labels.FirstOrDefault();
                }
                return null;
            }
            async Task<string?> Mdns() => device.Names.ContainsKey(NameSource.Mdns) || await Net.Query(ip, 5353, nic, DnsMessage.Query([(DnsMessage.ReverseName(ip), DnsMessage.PTR)]), 0.8) is not { } reply ? null
                : DnsMessage.Parse(reply).Select(r => r.Ptr).FirstOrDefault(p => p is not null)?.Labels.FirstOrDefault();
            // Different protocols do not interfere with each other and run at the same time.
            Task<string?> dnsTask = Dns(), mdnsTask = Mdns(); Task<byte[]?> netbiosTask = Net.Query(ip, 137, nic, NetBios.Request, 0.8), snmpTask = Net.Query(ip, 161, nic, Snmp.Request, 0.8);
            string? dnsName = await dnsTask, mdnsName = await mdnsTask;
            var netbios = await netbiosTask is { } nb ? NetBios.Parse(nb) : null;
            f.Snmp = await snmpTask is { } sn ? Snmp.Parse(sn) : null;
            if (upnp.TryGetValue(ip, out var url) && await WebProbe.Fetch(url) is { } xml) f.Upnp = UPnP.Parse(xml.Body);

            var ports = device.Ports.ToList();
            for (var i = 0; i < ports.Count && !cancel.IsCancellationRequested; i++) ports[i] = await PortInspector.Inspect(ports[i], ip, nic, config.Ports.FirstOrDefault(e => e.Name == ports[i].Service), f);
            if (!cancel.IsCancellationRequested && f.Product is null)
                f.Product = await Identify.Web(ip, device.With(d => { d.Ports = ports; if (dnsName is not null) d.Names[NameSource.Dns] = dnsName; if (mdnsName is not null) d.Names[NameSource.Mdns] = mdnsName; }), f);
            if (device.Has(22) && ports.FindIndex(p => p is { Number: 9100, Service: "Printing" or "Drucken" }) is >= 0 and var printer) ports[printer] = ports[printer] with { Service = "Port 9100" };
            lock (gate) findings[ip] = f;
            Update(ip, d =>
            {
                d.Ports = ports;
                void Name(NameSource source, string? name) { if (!string.IsNullOrEmpty(name) && !IsOpaque(name)) d.Names[source] = name; }
                Name(NameSource.Dns, dnsName); Name(NameSource.Mdns, mdnsName); Name(NameSource.Upnp, f.Upnp?.Name); Name(NameSource.NetBios, netbios?.Name); Name(NameSource.Modbus, f.Modbus?.Product);
                Name(NameSource.Web, WebName(f.Pages)); Name(NameSource.Device, f.Product?.Name); Name(NameSource.Snmp, f.Snmp?.Name);
                if (d.Mac is null && (netbios?.Mac ?? f.Product?.Mac) is { } mac) d.SetMac(mac);
                Classifier.Apply(f, d);
            });
            Report(0.75 + 0.25 * Interlocked.Increment(ref done) / list.Count, L("Identifying devices"));
        });
    }

    /// Last resort for a name: the web page title. Proxmox puts the host name there.
    internal static string? WebName(Dictionary<int, WebPage> pages)
    {
        foreach (var (_, page) in pages.OrderBy(p => p.Key == 8006 ? 0 : p.Key))
        {
            if (page.Status >= 400 || page.Title is not { } title) continue;
            if (Regex.Match(title, @"^\S+(?= - Proxmox)") is { Success: true } m) return m.Value;
            if (title.Length <= 40 && !Regex.IsMatch(title, @"^(web ?interface|welcome.*|index.*|home|login|log in|sign in|anmeld.*|dashboard|status|document|untitled.*|.*nginx.*|apache.*|it works.*|\d+ .*)$", RegexOptions.IgnoreCase)) return title;
        }
        return null;
    }

    /// UUIDs and long hex strings are useless as names.
    internal static bool IsOpaque(string name) => name.Length == 0 || IPv4.Parse(name) is not null || Regex.IsMatch(name, @"^[0-9a-fA-F-]{20,}$|^(ip-)?\d+-\d+-\d+-\d+$");
}
