using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

namespace ScanKit;

sealed class BonjourInfo
{
    public string? Host;
    public HashSet<string> Services = [];
    public Dictionary<string, Dictionary<string, string>> Txt = [];
}

/// Weg für Multicast-Pakete: direkt über einen Adapter oder durch SSH über den Router.
interface IMulticastLink
{
    void Send(byte[] bytes, IPv4 group, int port);
    List<(byte[] Data, IPv4 From)> Receive(double timeout);
}

sealed class LocalLink : IMulticastLink, IDisposable
{
    readonly Socket socket;
    LocalLink(Socket s) => socket = s;
    public static LocalLink? Open(NetworkAdapter a)
    {
        if (a.Address is not { } own) return null;
        var s = Net.Udp(null);
        try
        {
            s.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastInterface, own.Address.GetAddressBytes());
            s.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, 255);
            s.ReceiveBufferSize = 1 << 20;
            s.Bind(new IPEndPoint(own.Address, 0));
            return new(s);
        }
        catch (SocketException) { s.Dispose(); return null; }
    }
    public void Dispose() => socket.Dispose();
    public void Send(byte[] bytes, IPv4 group, int port) { try { socket.SendTo(bytes, new IPEndPoint(group.Address, port)); } catch (SocketException) { } }
    public List<(byte[], IPv4)> Receive(double timeout)
    {
        List<(byte[], IPv4)> result = [];
        if (!socket.Poll(TimeSpan.FromSeconds(timeout), SelectMode.SelectRead)) return result;
        var buffer = new byte[9216];
        while (socket.Available > 0)
        {
            EndPoint from = new IPEndPoint(IPAddress.Any, 0);
            try { var n = socket.ReceiveFrom(buffer, ref from); result.Add((buffer[..n], IPv4.From(((IPEndPoint)from).Address))); } catch (SocketException) { break; }
        }
        return result;
    }
}

static class Multicast
{
    static readonly string[] Types =
    [
        "_esphomelib._tcp", "_wled._tcp", "_shelly._tcp", "_http._tcp", "_https._tcp", "_hap._tcp", "_ipp._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_airplay._tcp", "_raop._tcp", "_companion-link._tcp",
        "_device-info._tcp", "_smb._tcp", "_ssh._tcp", "_workstation._tcp", "_googlecast._tcp", "_apple-mobdev2._tcp", "_rdlink._tcp", "_hue._tcp", "_home-assistant._tcp", "_mqtt._tcp", "_matter._tcp", "_sonos._tcp", "_axis-video._tcp", "_adisk._tcp"
    ];

    public static Dictionary<IPv4, BonjourInfo> Bonjour(IMulticastLink link, double seconds, CancellationToken cancel)
    {
        var group = IPv4.Of("224.0.0.251");
        void Ask(IEnumerable<(DnsName, ushort)> questions) { foreach (var part in questions.Chunk(9)) link.Send(DnsMessage.Query(part, unicastReply: true), group, 5353); }
        var browse = Types.Select(t => (new DnsName(t + ".local"), DnsMessage.PTR)).ToList();
        Dictionary<DnsName, HashSet<IPv4>> hosts = []; Dictionary<DnsName, DnsName> targets = []; Dictionary<DnsName, IPv4> instances = []; Dictionary<DnsName, Dictionary<string, string>> texts = [];
        var clock = Stopwatch.StartNew(); var step = 0;
        while (clock.Elapsed.TotalSeconds < seconds && !cancel.IsCancellationRequested)
        {
            var t = clock.Elapsed.TotalSeconds;
            if (step == 0 || step == 1 && t > 0.8 || step == 2 && t > 2) { Ask(browse); step++; }
            else if (step == 3 && t > 2.6 || step == 4 && t > 3.4)
            {
                // Fehlende Details gezielt nachfragen.
                Ask(instances.Keys.Where(k => !targets.ContainsKey(k)).SelectMany(k => new[] { (k, DnsMessage.SRV), (k, DnsMessage.TXT) }));
                Ask(targets.Values.Distinct().Where(h => !hosts.ContainsKey(h)).Select(h => (h, DnsMessage.A)));
                step++;
            }
            foreach (var (data, from) in link.Receive(0.1))
                foreach (var r in DnsMessage.Parse(data))
                {
                    if (r.A is { } ip) { if (!hosts.TryGetValue(r.Name, out var set)) hosts[r.Name] = set = []; set.Add(ip); }
                    else if (r.Ptr is { } name) { if (name.Service is not null) instances.TryAdd(name, from); }
                    else if (r.Srv is { } host) { targets[r.Name] = host; instances.TryAdd(r.Name, from); }
                    else if (r.Txt is { } pairs) texts[r.Name] = pairs;
                }
        }
        Dictionary<IPv4, BonjourInfo> result = [];
        BonjourInfo Info(IPv4 ip) => result.TryGetValue(ip, out var i) ? i : result[ip] = new();
        foreach (var (instance, from) in instances)
        {
            if (instance.Service is not { } service) continue;
            // Repeater antworten stellvertretend, deshalb zählt der A-Eintrag mehr als der Absender.
            var addresses = targets.TryGetValue(instance, out var h) && hosts.TryGetValue(h, out var known) ? known : [from];
            foreach (var ip in addresses) { Info(ip).Services.Add(service); if (texts.TryGetValue(instance, out var text)) Info(ip).Txt[service] = text; }
        }
        foreach (var (host, addresses) in hosts) foreach (var ip in addresses) Info(ip).Host = host.Labels.FirstOrDefault();
        return result;
    }

    /// Liefert die Beschreibungs-URL je Gerät. Fremde Adressen in LOCATION werden verworfen.
    public static Dictionary<IPv4, string> Ssdp(IMulticastLink link, double seconds, CancellationToken cancel)
    {
        Dictionary<IPv4, string> result = []; var clock = Stopwatch.StartNew(); var sent = 0;
        while (clock.Elapsed.TotalSeconds < seconds && !cancel.IsCancellationRequested)
        {
            if (sent < 2 && clock.Elapsed.TotalSeconds >= sent * 0.7)
            {
                foreach (var target in new[] { "ssdp:all", "upnp:rootdevice" })
                    link.Send(System.Text.Encoding.ASCII.GetBytes($"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {target}\r\n\r\n"), IPv4.Of("239.255.255.250"), 1900);
                sent++;
            }
            foreach (var (data, from) in link.Receive(0.1))
                foreach (var line in Text.Utf8(data).Split(['\r', '\n']))
                    if (line.StartsWith("location:", StringComparison.OrdinalIgnoreCase) && Uri.TryCreate(line[9..].Trim(), UriKind.Absolute, out var url) && url.Scheme == "http" && url.Host == from.ToString()) result.TryAdd(from, url.AbsoluteUri);
        }
        return result;
    }
}

static class NetBios
{
    public static readonly byte[] Request = [0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20, 0x43, 0x4B, .. Enumerable.Repeat((byte)0x41, 30), 0, 0, 0x21, 0, 1];
    public static (string Name, string? Mac)? Parse(byte[] d)
    {
        if (d.Length <= 57) return null;
        int count = d[56], end = 57 + count * 18;
        if (d.Length < end) return null;
        for (var i = 57; i < end; i += 18)
            if (d[i + 15] == 0 && (d[i + 16] & 0x80) == 0) // eindeutiger Name, Workstation-Dienst
                return Text.Clean(Text.Utf8(d.AsSpan(i, 15))) is { } name ? (name, end + 6 <= d.Length && d.AsSpan(end, 6).ContainsAnyExcept((byte)0) ? Vendors.Format(d.AsSpan(end, 6)) : null) : null;
        return null;
    }
}

static class Modbus
{
    public sealed record Identity(string? Vendor = null, string? Product = null, string? Revision = null);

    /// Nur lesend: „Read Device Identification“ (Funktion 43/14). Eine Ablehnung bestätigt Modbus trotzdem.
    public static Identity? Parse(byte[] d)
    {
        if (d.Length < 9 || d[2] != 0 || d[3] != 0) return null;
        if ((d[7] & 0x80) != 0) return new();
        if (d[7] != 0x2B || d.Length < 14 || d[8] != 0x0E) return null;
        var identity = new Identity(); var i = 14;
        for (var n = 0; n < d[13] && i + 2 <= d.Length && i + 2 + d[i + 1] <= d.Length; n++)
        {
            var text = Text.Clean(Text.Utf8(d.AsSpan(i + 2, d[i + 1]))) ?? "";
            identity = d[i] switch { 0 => identity with { Vendor = text }, 1 => identity with { Product = text }, 2 => identity with { Revision = text }, _ => identity };
            i += 2 + d[i + 1];
        }
        return identity;
    }

    static bool IsComplete(List<byte> d) => d.Count >= 6 && d.Count >= 6 + (d[4] << 8 | d[5]);

    public static async Task<Identity?> Identify(IPv4 ip, int port, int? nic)
    {
        var answered = false;
        using (var session = await TcpSession.Open(ip, port, nic, 2))
        {
            if (session is null) return null;
            foreach (byte unit in new byte[] { 1, 255 })
                if (Parse(await session.Exchange([0, unit, 0, 0, 0, 5, unit, 0x2B, 0x0E, 1, 0], 1.5, IsComplete)) is { } id) { answered = true; if (id.Vendor is not null || id.Product is not null) return id; }
        }
        foreach (byte unit in new byte[] { 1, 126 })
        {
            using var session = await TcpSession.Open(ip, port, nic, 2);
            if (session is null) break;
            var reply = await session.Exchange([0, unit, 0, 0, 0, 6, unit, 3, 0x9C, 0x40, 0, 52], 1.5, IsComplete);
            if (SunSpec(reply) is { } id) return id;
            if (reply.Length >= 9 && (reply[7] & 0x7F) == 3) answered = true;
        }
        return answered ? new() : null;
    }

    /// Wechselrichter und Zähler nach SunSpec nennen Hersteller und Modell ab Register 40000. Nur lesend (Funktion 3).
    public static Identity? SunSpec(byte[] d)
    {
        if (d.Length < 9 + 104 || d[7] != 3 || !d.AsSpan(9, 4).SequenceEqual("SunS"u8)) return null;
        string? Part(int from, int count) => Text.Clean(Text.Utf8(d.AsSpan(9 + from, count)).Split('\0')[0]);
        return new(Part(8, 32), Part(40, 32), Part(88, 16));
    }
}

sealed record WebPage(string Scheme, int Status, string? Title, string? Server, string Body, string? Certificate = null)
{
    public string Start => Body.Length > 20_000 ? Body[..20_000] : Body;
}

static class WebProbe
{
    public static async Task<WebPage?> Fetch(string url, double timeout = 3.5)
    {
        string? certificate = null;
        // Geräte im lokalen Netz haben fast immer selbst signierte Zertifikate. Es werden nur öffentliche Startseiten gelesen, keine Zugangsdaten gesendet.
        using var handler = new SocketsHttpHandler
        {
            UseProxy = false, UseCookies = false, AllowAutoRedirect = false, ConnectTimeout = TimeSpan.FromSeconds(timeout), AutomaticDecompression = DecompressionMethods.All,
            SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, c, _, _) => { if (c is not null) certificate = Text.Clean(new X509Certificate2(c).GetNameInfo(X509NameType.SimpleName, false), 80); return true; }
            }
        };
        using var client = new HttpClient(handler);
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(timeout + 0.5));
        try
        {
            var uri = new Uri(url); var host = uri.Host;
            for (var hop = 0; ; hop++)
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, uri);
                request.Headers.TryAddWithoutValidation("User-Agent", "Netzwerkscanner");
                request.Headers.TryAddWithoutValidation("Accept", "*/*");
                using var r = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, limit.Token);
                // Weiterleitungen nur auf demselben Gerät folgen.
                if ((int)r.StatusCode is >= 300 and < 400 && hop < 5 && r.Headers.Location is { } next)
                {
                    var target = new Uri(uri, next);
                    if (target.Host == host && target.Scheme is ("http" or "https")) { uri = target; continue; }
                }
                using var stream = await r.Content.ReadAsStreamAsync(limit.Token);
                var data = new MemoryStream(); var buffer = new byte[16_384];
                try { while (data.Length < 131_072) { var n = await stream.ReadAsync(buffer, limit.Token); if (n == 0) break; data.Write(buffer, 0, n); } }
                catch (Exception e) when (e is IOException or HttpRequestException or OperationCanceledException or InvalidDataException) { }
                var body = Text.Utf8(data.ToArray());
                return new(uri.Scheme, (int)r.StatusCode, Title(body), r.Headers.TryGetValues("Server", out var s) ? Text.Clean(string.Join(' ', s), 80) : null, body, certificate);
            }
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or IOException or SocketException or UriFormatException or InvalidOperationException or NotSupportedException) { return null; }
    }

    public static string? Title(string html)
    {
        var m = Regex.Match(html, "<title[^>]*>([^<]*)", RegexOptions.IgnoreCase);
        return m.Success ? Text.Clean(Text.Words(WebUtility.HtmlDecode(m.Groups[1].Value)), 80) : null;
    }
}

static class UPnP
{
    public sealed record Description(string? Name, string? Maker, string? Model);
    public static Description Parse(string xml)
    {
        string? Tag(string name) { var m = Regex.Match(xml, $"<{name}>(.*?)</{name}>", RegexOptions.Singleline); return m.Success ? Text.Clean(WebUtility.HtmlDecode(m.Groups[1].Value), 80) : null; }
        return new(Tag("friendlyName"), Tag("manufacturer"), Tag("modelName"));
    }
}
