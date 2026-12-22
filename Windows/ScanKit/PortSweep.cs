using System.Text.RegularExpressions;

namespace ScanKit;

/// Examines what is behind an open port.
static class PortInspector
{
    /// Usual assignment. Just a hint, because anything can run on any port.
    static readonly Dictionary<int, string> Usual = new()
    {
        [21] = "FTP", [23] = "Telnet", [25] = "SMTP", [102] = "Siemens S7", [110] = "POP3", [111] = "RPC", [135] = "Windows RPC", [139] = "NetBIOS", [143] = "IMAP", [389] = "LDAP", [502] = "Modbus", [515] = L("LPD printing"), [548] = "AFP", [587] = "SMTP", [873] = "rsync", [993] = "IMAPS",
        [1400] = "Sonos", [1880] = "Node-RED", [2049] = "NFS", [2375] = "Docker", [2404] = "IEC 60870-5-104", [3000] = "Grafana", [3306] = "MySQL", [3493] = L("NUT (UPS)"), [4840] = "OPC UA", [5060] = "SIP", [5353] = "mDNS", [5357] = L("Windows device discovery"), [5432] = "PostgreSQL",
        [6379] = "Redis", [6668] = "Tuya", [7000] = "AirPlay", [8086] = "InfluxDB", [8291] = "MikroTik WinBox", [8554] = "RTSP", [8581] = "Homebridge", [9090] = L("Prometheus or Cockpit"), [9443] = "Portainer", [20000] = "DNP3", [32400] = "Plex", [44818] = "EtherNet/IP",
        [47808] = "BACnet", [49152] = "UPnP", [62078] = "iPhone-Sync"
    };
    /// These services do not speak HTTP and should not receive foreign requests.
    static readonly int[] Untouched = [102, 502, 515, 2404, 4840, 9100, 20000, 44818, 47808];

    public static async Task<OpenPort> Inspect(OpenPort port, IPv4 ip, int? nic, PortEntry? entry, Findings f)
    {
        if (port.OpenWith.IsWeb())
        {
            var first = port.Number == 5000 || port.OpenWith == OpenWith.Http ? "http" : "https";
            if (await Page(ip, port.Number, first) is not { } page) return entry?.Signature is null ? port : port with { Service = $"Port {port.Number}", OpenWith = OpenWith.None };
            lock (f) f.Pages[port.Number] = page;
            port = port with { OpenWith = page.Scheme == "https" ? OpenWith.Https : OpenWith.Http, Detail = page.Title ?? page.Server };
            if (entry?.Signature is { } signature)
            {
                if (page.Server?.Contains("AirTunes") == true) port = port with { Service = "AirPlay", OpenWith = OpenWith.None };
                else if (!Regex.IsMatch($"{page.Title}{page.Server}{page.Start}", signature, RegexOptions.IgnoreCase)) port = port with { Service = page.Scheme.ToUpperInvariant() };
            }
        }
        else if (port.OpenWith == OpenWith.Ssh) { if (SshBanner(await Greeting(ip, port.Number, nic)) is { } text) { f.Banner = text; port = port with { Detail = text }; } }
        else if (port.Service == "Modbus")
        {
            f.Modbus = await Modbus.Identify(ip, port.Number, nic);
            port = port with { Detail = string.Join(' ', new[] { f.Modbus?.Vendor, f.Modbus?.Product, f.Modbus?.Revision }.Where(t => !string.IsNullOrEmpty(t))) };
        }
        else if (port.Service == "ESPHome" && await Identify.EspHome(ip, port.Number, nic) is { } info) { f.Product = info; port = port with { Detail = info.Firmware is { } v ? $"Version {v}" : null }; }
        return port;
    }

    /// For ports without an entry in the port list: listen first, then try a web interface.
    public static async Task<OpenPort> Explore(OpenPort port, IPv4 ip, int? nic, Findings f)
    {
        var hint = Usual.TryGetValue(port.Number, out var usual) ? L($"Usually {usual}") : null;
        var hello = await Greeting(ip, port.Number, nic);
        if (SshBanner(hello) is { } ssh) return port with { Service = "SSH", OpenWith = port.Number == 22 ? OpenWith.Ssh : OpenWith.None, Detail = ssh };
        var line = Text.Clean(Text.Utf8(hello.AsSpan(0, Math.Min(200, hello.Length))).Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault(), 80);
        if (line is { Length: >= 4 } && !hello.Any(b => b < 9 || b is > 13 and < 32 || b > 126)) return line.StartsWith("RFB ") ? port with { Service = L("Screen Sharing"), OpenWith = OpenWith.Vnc, Detail = line } : port with { Detail = line };
        if (Untouched.Contains(port.Number) || await Page(ip, port.Number, "http") is not { } page || page is { Status: 400, Title: null }) return port with { Detail = hint };
        lock (f) f.Pages[port.Number] = page;
        return port with { Service = page.Scheme.ToUpperInvariant(), OpenWith = page.Scheme == "https" ? OpenWith.Https : OpenWith.Http, Detail = page.Title ?? page.Server ?? hint };
    }

    static async Task<WebPage?> Page(IPv4 ip, int port, string first)
    {
        var page = await WebProbe.Fetch($"{first}://{ip}:{port}/") ?? await WebProbe.Fetch($"{(first == "http" ? "https" : "http")}://{ip}:{port}/");
        // Many servers answer "plain HTTP to an HTTPS port" with 400. The encrypted page counts then.
        return page is { Status: 400, Scheme: "http" } ? await WebProbe.Fetch($"https://{ip}:{port}/", 6) ?? page with { Title = null } : page;
    }
    static async Task<byte[]> Greeting(IPv4 ip, int port, int? nic)
    {
        using var s = await TcpSession.Open(ip, port, nic, 1.5);
        return s is null ? [] : await s.Exchange([], 1.5, d => d.Contains(10));
    }
    internal static string? SshBanner(byte[] data)
    {
        var line = Text.Utf8(data).Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
        return line.StartsWith("SSH-") ? Text.Clean(line.Split('-', 3)[^1], 60) : null;
    }
}

/// Checks all 65,535 TCP ports of a single device.
public sealed class PortSweep(Device device, IReadOnlyList<NetworkAdapter> adapters, IReadOnlyList<PortEntry> entries)
{
    /// Returns null after cancellation.
    public async Task<List<OpenPort>?> Run(CancellationToken cancel, Action<double> progress)
    {
        var adapter = adapters.FirstOrDefault(a => a.Name == device.Adapter && a.Network.Contains(device.Ip)) ?? adapters.FirstOrDefault(a => a.Network.Contains(device.Ip));
        var isLocal = adapter?.IsLocal ?? false; var nic = adapter?.Index; var ip = device.Ip;
        // Microcontrollers have only a few free connections and may restart if there are too many.
        var isSmall = device.Categories.Contains(Category.Esp) || device.Categories.Contains(Category.Modbus) && !device.Has(22);
        // Some devices stay silent on closed ports. The timeout then determines the duration, so it follows the measured response time.
        var wait = isLocal ? Math.Clamp((device.Latency ?? 0.1) * 12, 0.35, 0.8) : Math.Clamp((device.Latency ?? 0.3) * 6, 0.8, 2);
        HashSet<int> open = []; var reported = 0.0;
        await TcpScanner.Run(65_535, i => new(ip, i + 1, nic), isSmall ? 12 : isLocal ? 300 : 200, wait, cancel,
            n => { var v = n / 65_535.0; if (v - reported > 0.004) { reported = v; progress(v * 0.95); } }, (p, r, _) => { if (r == ProbeResult.Open) open.Add(p.Port); });
        if (cancel.IsCancellationRequested) return null;

        // Ports that were open before remain, even if a single attempt was lost under load.
        var result = device.Ports.ToDictionary(p => (int)p.Number); var known = result.Keys.ToHashSet(); var gate = new Lock(); var done = 0;
        await Parallel.ForEachAsync(open.Except(known).Order(), new ParallelOptions { MaxDegreeOfParallelism = isSmall ? 1 : 8 }, async (number, _) =>
        {
            if (cancel.IsCancellationRequested) return;
            var entry = entries.FirstOrDefault(e => e.Parsed?.Contains((uint)number) == true); var f = new Findings();
            var port = new OpenPort((ushort)number, entry?.Name ?? $"Port {number}", entry?.OpenWith ?? OpenWith.None);
            port = entry is null ? await PortInspector.Explore(port, ip, nic, f) : await PortInspector.Inspect(port, ip, nic, entry, f);
            lock (gate) { result[number] = port; progress(0.95 + 0.05 * ++done / open.Count); }
        });
        return cancel.IsCancellationRequested ? null : [.. result.Values.OrderBy(p => p.Number)];
    }
}
