using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace ScanKit;

public enum AdapterGroup { Pc, Virtual, Vpn }

public sealed record NetworkAdapter(string Id, string Interface, int Index, string Name, string Note, AdapterGroup Group, Cidr Network, IPv4? Address = null, string? Mac = null, IPv4? Router = null, bool IsPrimary = false, bool IsWireless = false)
{
    /// Name des Subnet-Routers im Tailnet, Vorschlag für SSH.
    public string? RouterName { get; init; }
    /// Direkt verbunden, ARP und Multicast funktionieren.
    public bool IsLocal => Group != AdapterGroup.Vpn;
    public static string GroupLabel(AdapterGroup g) => g switch { AdapterGroup.Pc => "Dieser PC", AdapterGroup.Virtual => "Virtuelle Maschinen", _ => "Tailscale und VPN" };
}

public static class SystemNetwork
{
    static readonly string[] VpnWords = ["Tailscale", "WireGuard", "OpenVPN", "TAP-", "Wintun", "VPN", "ZeroTier", "Fortinet", "AnyConnect", "WAN Miniport"];
    static readonly string[] VirtualWords = ["Hyper-V Virtual", "VMware", "VirtualBox", "Parallels Virtual"];

    static readonly IPv4 TailscaleBase = IPv4.Of("100.64.0.0");

    public static List<NetworkAdapter> Adapters()
    {
        List<NetworkAdapter> result = [];
        var routes = Routes();
        Dictionary<Cidr, string>? routerNames = null;
        IPv4? primary = null;
        // Öffnet nur einen Socket, es wird nichts gesendet.
        try { using var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp); s.Connect("9.9.9.9", 9); primary = IPv4.From(((System.Net.IPEndPoint)s.LocalEndPoint!).Address); } catch (SocketException) { }

        foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (n.OperationalStatus != OperationalStatus.Up || n.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            IPInterfaceProperties p; int index;
            try { p = n.GetIPProperties(); index = p.GetIPv4Properties()?.Index ?? 0; } catch (NetworkInformationException) { continue; }
            if (index == 0) continue;
            foreach (var u in p.UnicastAddresses.Where(u => u.Address.AddressFamily == AddressFamily.InterNetwork))
            {
                var ip = IPv4.From(u.Address);
                if (u.PrefixLength >= 31 || VpnWords.Any(w => n.Description.Contains(w, StringComparison.OrdinalIgnoreCase)) || n.NetworkInterfaceType == NetworkInterfaceType.Ppp)
                {
                    var isTailscale = new Cidr(TailscaleBase, 10).Contains(ip);
                    if (isTailscale) routerNames ??= TailscaleRouters();
                    var nets = routes.Where(r => r.Index == index && r.Destination.Prefix is >= 16 and <= 30 && r.Destination.Base.IsPrivate && r.Destination.Base.Raw >> 28 != 14).Select(r => r.Destination).Distinct().OrderBy(d => d.Base);
                    foreach (var net in nets)
                    {
                        var router = routerNames?.GetValueOrDefault(net);
                        result.Add(new($"{n.Id}/{net}", n.Name, index, net.ToString(), !isTailscale ? $"Über VPN ({n.Name})" : router is null ? "Über Tailscale" : $"Über {router}", AdapterGroup.Vpn, net) { RouterName = isTailscale ? router : null });
                    }
                    continue;
                }
                var gateway = p.GatewayAddresses.Where(g => g.Address.AddressFamily == AddressFamily.InterNetwork).Select(g => (IPv4?)IPv4.From(g.Address)).FirstOrDefault(g => g is { Raw: not 0 });
                var network = new Cidr(ip, u.PrefixLength);
                // Ein „externer“ Hyper-V-Switch trägt die echte LAN-Adresse des PCs und hat dann ein Gateway.
                var isVirtual = gateway is null && VirtualWords.Any(w => n.Description.Contains(w, StringComparison.OrdinalIgnoreCase));
                var mac = n.GetPhysicalAddress().GetAddressBytes();
                result.Add(new($"{n.Id}/{network}", n.Name, index, n.Name, ip.IsLinkLocal ? $"{ip}, ohne DHCP" : ip.ToString(), isVirtual ? AdapterGroup.Virtual : AdapterGroup.Pc, network, ip,
                    mac.Length == 6 ? Vendors.Format(mac) : null, gateway, ip == primary, n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211));
            }
        }
        if (!result.Any(a => a.IsPrimary) && result.FindIndex(a => a is { Group: AdapterGroup.Pc, Router: not null }) is >= 0 and var i) result[i] = result[i] with { IsPrimary = true };
        // Aktiver Adapter zuerst, VPN und Link-Local zuletzt.
        return [.. result.OrderBy(a => a.IsPrimary ? 0 : a.Network.Base.IsLinkLocal ? 4 : a.Group == AdapterGroup.Pc ? 1 : a.Group == AdapterGroup.Virtual ? 2 : 3)];
    }

    /// MAC-Adressen aller Schnittstellen dieses PCs, auch der inaktiven.
    internal static HashSet<string> OwnMacs() => [.. NetworkInterface.GetAllNetworkInterfaces().Select(n => n.GetPhysicalAddress().GetAddressBytes()).Where(b => b.Length == 6).Select(b => Vendors.Format(b))];

    /// Namen der Subnet-Router aus der Tailscale-App, sofern installiert.
    static Dictionary<Cidr, string> TailscaleRouters()
    {
        Dictionary<Cidr, string> result = [];
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Tailscale", "tailscale.exe");
        if (!File.Exists(path)) return result;
        try
        {
            using var p = Process.Start(new ProcessStartInfo(path, "status --json") { RedirectStandardOutput = true, CreateNoWindow = true, UseShellExecute = false, StandardOutputEncoding = System.Text.Encoding.UTF8 })!;
            var text = p.StandardOutput.ReadToEndAsync();
            if (!text.Wait(3000)) { p.Kill(); return result; }
            using var json = JsonDocument.Parse(text.Result);
            if (json.RootElement.TryGetProperty("Peer", out var peers) && peers.ValueKind == JsonValueKind.Object)
                foreach (var peer in peers.EnumerateObject())
                    if (peer.Value.TryGetProperty("HostName", out var host) && peer.Value.TryGetProperty("PrimaryRoutes", out var routes) && routes.ValueKind == JsonValueKind.Array)
                        foreach (var r in routes.EnumerateArray())
                            if (r.GetString()?.Split('/') is [var a, var b] && IPv4.Parse(a) is { } ip && int.TryParse(b, out var prefix)) result[new Cidr(ip, prefix)] = host.GetString() ?? "";
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or System.ComponentModel.Win32Exception or AggregateException) { }
        return result;
    }

    // MARK: Routing- und Nachbartabelle

    [DllImport("iphlpapi.dll")] static extern int GetIpForwardTable2(ushort family, out nint table);
    [DllImport("iphlpapi.dll")] static extern int GetIpNetTable2(ushort family, out nint table);
    [DllImport("iphlpapi.dll")] static extern void FreeMibTable(nint table);
    [DllImport("iphlpapi.dll")] static extern int ResolveIpNetEntry2(byte[] row, nint source);

    static List<byte[]> Rows(Func<nint> load, int size)
    {
        List<byte[]> rows = [];
        var table = load();
        if (table == 0) return rows;
        var count = Marshal.ReadInt32(table);
        for (var i = 0; i < count; i++) { var row = new byte[size]; Marshal.Copy(table + 8 + i * size, row, 0, size); rows.Add(row); }
        FreeMibTable(table);
        return rows;
    }

    internal static List<(Cidr Destination, int Index)> Routes() =>
        [.. Rows(() => GetIpForwardTable2(2, out var t) == 0 ? t : 0, 104).Select(r => (new Cidr(IPv4.From(r.AsSpan(16, 4)), r[40]), BitConverter.ToInt32(r, 8)))];

    internal readonly record struct Neighbor(IPv4 Ip, string Mac, int Index);

    /// Zustände 0 und 1 sind unbeantwortet, 6 steht für feste Einträge wie Multicast.
    internal static List<Neighbor> ArpTable() =>
        [.. Rows(() => GetIpNetTable2(2, out var t) == 0 ? t : 0, 88)
            .Where(r => BitConverter.ToInt32(r, 72) == 6 && BitConverter.ToInt32(r, 76) is >= 2 and <= 5 && r.AsSpan(40, 6).ContainsAnyExcept((byte)0) && (r[40] & 1) == 0)
            .Select(r => new Neighbor(IPv4.From(r.AsSpan(4, 4)), Vendors.Format(r.AsSpan(40, 6)), BitConverter.ToInt32(r, 28)))];

    internal static string? MacOf(IPv4 ip) => ArpTable().Where(n => n.Ip == ip).Select(n => n.Mac).FirstOrDefault();

    /// Fragt per ARP, wer die Adresse benutzt. Klappt auch für Adressen außerhalb des eigenen Netzes und braucht keine Administratorrechte.
    /// Blockiert ohne Antwort gut drei Sekunden.
    static string? Resolve(IPv4 ip, int nic)
    {
        var row = new byte[88];
        row[0] = 2; ip.Bytes.CopyTo(row, 4); BitConverter.GetBytes(nic).CopyTo(row, 28);
        return ResolveIpNetEntry2(row, 0) == 0 && BitConverter.ToInt32(row, 72) == 6 && (row[40] & 1) == 0 && row.AsSpan(40, 6).ContainsAnyExcept((byte)0) ? Vendors.Format(row.AsSpan(40, 6)) : null;
    }

    /// `hit` läuft auf vielen Threads. `perSecond` verteilt die Anfragen: ARP-Rundrufe im Schwall gehen im WLAN zum Teil verloren.
    internal static void ResolveAll(IReadOnlyList<(IPv4 Ip, int Nic)> targets, int parallel, int perSecond, CancellationToken cancel, Action<IPv4, string> hit, Action<int>? progress = null)
    {
        int next = -1, done = 0; var clock = Stopwatch.StartNew();
        var threads = Enumerable.Range(0, Math.Min(parallel, targets.Count)).Select(_ => new Thread(() =>
        {
            int i;
            while (!cancel.IsCancellationRequested && (i = Interlocked.Increment(ref next)) < targets.Count)
            {
                var early = i * 1000L / perSecond - clock.ElapsedMilliseconds;
                if (early > 0 && cancel.WaitHandle.WaitOne((int)early)) return;
                if (Resolve(targets[i].Ip, targets[i].Nic) is { } mac) hit(targets[i].Ip, mac);
                progress?.Invoke(Interlocked.Increment(ref done));
            }
        }, 256 * 1024) { IsBackground = true }).ToList();
        threads.ForEach(t => t.Start());
        threads.ForEach(t => t.Join());
    }

    /// Pingt alle Adressen einmal, viele gleichzeitig. `perSecond` verteilt sie wie bei `ResolveAll`, denn auch ein Ping beginnt lokal mit einem ARP-Rundruf.
    internal static async Task PingAll(IReadOnlyCollection<IPv4> targets, int timeout, int parallel, CancellationToken cancel, Action<IPv4, double> answered, Action? step = null, int perSecond = 0)
    {
        var clock = Stopwatch.StartNew(); var index = -1;
        await Parallel.ForEachAsync(targets, new ParallelOptions { MaxDegreeOfParallelism = parallel }, async (ip, _) =>
        {
            if (perSecond > 0 && Interlocked.Increment(ref index) * 1000L / perSecond - clock.ElapsedMilliseconds is > 0 and var early) await Task.WhenAny(Task.Delay((int)early, cancel));
            if (cancel.IsCancellationRequested) return;
            try
            {
                using var ping = new Ping();
                var start = Stopwatch.GetTimestamp();
                var r = await ping.SendPingAsync(ip.Address, timeout);
                if (r.Status == IPStatus.Success && IPv4.From(r.Address) == ip) answered(ip, r.RoundtripTime > 0 ? r.RoundtripTime / 1000.0 : Math.Min(0.001, Stopwatch.GetElapsedTime(start).TotalSeconds));
            }
            catch (PingException) { }
            step?.Invoke();
        });
    }
}
