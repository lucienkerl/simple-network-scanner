using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ScanKit;

/// Was ein Gerät über sich selbst verrät. Alle Abfragen lesen nur und senden keine Zugangsdaten.
sealed record ProductInfo(string Kind, string Source, string? Name = null, string? Model = null, string? Firmware = null, string? Mac = null);

static class Text
{
    public static string? Clean(string? s, int max = int.MaxValue)
    {
        var t = new string([.. (s ?? "").Where(c => !char.IsControl(c))]).Trim();
        return t.Length == 0 ? null : t.Length > max ? t[..max] : t;
    }
    public static string Words(string s) => string.Join(' ', s.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
    public static string Utf8(ReadOnlySpan<byte> b) => Encoding.UTF8.GetString(b);
}

static class Identify
{
    // MARK: Antworten auswerten

    public static string? NormalizedMac(string? text)
    {
        var hex = new string([.. (text ?? "").Where(char.IsAsciiHexDigit)]).ToUpperInvariant();
        return hex.Length != 12 || hex == "000000000000" ? null : Vendors.Format(Convert.FromHexString(hex));
    }

    static JsonElement? Object(string body)
    {
        try { using var d = JsonDocument.Parse(body); return d.RootElement.ValueKind == JsonValueKind.Object ? d.RootElement.Clone() : null; } catch (JsonException) { return null; }
    }
    static JsonElement? Get(JsonElement? o, string key) => o is { ValueKind: JsonValueKind.Object } e && e.TryGetProperty(key, out var v) && v.ValueKind != JsonValueKind.Null ? v : null;
    static string? Str(JsonElement? o, string key) => Get(o, key) is { ValueKind: JsonValueKind.String } v ? v.GetString() : null;
    /// Werksnamen sagen nichts aus und verdrängen sonst bessere Namen.
    static string? OwnName(string? value, string? factory = null) => Text.Clean(value, 60) is { } t && !t.Equals(factory, StringComparison.OrdinalIgnoreCase) ? t : null;

    public static ProductInfo? Shelly(string body)
    {
        var o = Object(body);
        if (NormalizedMac(Str(o, "mac")) is not { } mac || Get(o, "type") is null && Get(o, "gen") is null && Get(o, "app") is null) return null;
        var model = Str(o, "app") ?? Str(o, "type");
        var firmware = Str(o, "ver");
        if (firmware is null && Str(o, "fw") is { } fw) { var last = fw.Split('/')[^1]; firmware = last.Split('-').FirstOrDefault(p => p.StartsWith('v')) ?? last; }
        return new(model is null ? "Shelly" : $"Shelly {model}", "Shelly", OwnName(Str(o, "name")), Str(o, "model") ?? model, firmware, mac);
    }

    public static ProductInfo? Wled(string body)
    {
        var o = Object(body);
        if (Str(o, "ver") is not { } version || Str(o, "brand") != "WLED" && Get(o, "leds") is null) return null;
        var count = Get(Get(o, "leds"), "count") is { ValueKind: JsonValueKind.Number } c ? c.GetInt32() : (int?)null;
        return new(count is null ? "WLED" : $"WLED mit {count} LEDs", "WLED", OwnName(Str(o, "name"), "WLED"), Str(o, "arch")?.ToUpperInvariant(), version, NormalizedMac(Str(o, "mac")));
    }

    public static ProductInfo? Tasmota(string body)
    {
        var o = Object(body);
        if (Get(o, "StatusFWR") is not { } fw) return null;
        var status = Get(o, "Status");
        var friendly = Get(status, "FriendlyName") is { ValueKind: JsonValueKind.Array } a && a.GetArrayLength() > 0 && a[0].ValueKind == JsonValueKind.String ? a[0].GetString() : null;
        return new("Tasmota", "Tasmota", OwnName(Str(status, "DeviceName"), "Tasmota") ?? OwnName(friendly, "Tasmota"), Str(fw, "Hardware"), Str(fw, "Version")?.Split('(')[0], NormalizedMac(Str(Get(o, "StatusNET"), "Mac")));
    }

    public static ProductInfo? Loxone(string body)
    {
        var snr = Regex.Match(body, @"snr['""\\]*\s*:\s*['""\\]*([0-9A-Fa-f:]{12,17})");
        if (!body.Contains("cfg/api") || !snr.Success) return null;
        var version = Regex.Match(body, @"version['""\\]*\s*:\s*['""\\]*([0-9.]+)");
        return new("Loxone Miniserver", "Loxone", Firmware: version.Success ? version.Groups[1].Value : null, Mac: NormalizedMac(snr.Groups[1].Value));
    }

    /// Antwort auf „Hello“ der ESPHome-Schnittstelle. Verschlüsselte Geräte antworten anders und liefern hier nichts.
    public static ProductInfo? EspHome(byte[] d)
    {
        var i = 1;
        int? Varint()
        {
            int value = 0, shift = 0;
            while (i < d.Length && shift < 28) { var b = d[i++]; value |= (b & 0x7F) << shift; if ((b & 0x80) == 0) return value; shift += 7; }
            return null;
        }
        if (d.Length == 0 || d[0] != 0 || Varint() is not { } length || Varint() != 2 || i + length > d.Length) return null;
        var end = i + length;
        Dictionary<int, string> texts = [];
        while (i < end && Varint() is { } tag)
        {
            if ((tag & 7) == 0) { if (Varint() is null) break; }
            else if ((tag & 7) == 2) { if (Varint() is not { } n || n > end - i) break; texts[tag >> 3] = Text.Utf8(d.AsSpan(i, n)); i += n; }
            else break;
        }
        if (!texts.ContainsKey(3) && !texts.ContainsKey(4)) return null;
        var fw = Regex.Match(texts.GetValueOrDefault(3) ?? "", @"v?(\d{4}\.[\w.]+)");
        return new("ESP mit ESPHome", "ESPHome", OwnName(texts.GetValueOrDefault(4)), Firmware: fw.Success ? fw.Groups[1].Value : null);
    }

    // MARK: Abfragen

    public static async Task<ProductInfo?> EspHome(IPv4 ip, int port, int? nic)
    {
        using var s = await TcpSession.Open(ip, port, nic, 1.5);
        return s is null ? null : EspHome(await s.Exchange([0, 0, 1], 1.5, d => d.Count > 2 && d.Count >= 3 + d[1]));
    }

    /// Fragt nur nach, wenn es schon einen Hinweis auf das Produkt gibt.
    public static async Task<ProductInfo?> Web(IPv4 ip, Device device, Findings f)
    {
        if (device.Ports.Where(p => f.Pages.ContainsKey(p.Number)).MinBy(p => p.Number) is not { } port) return null;
        var page = f.Pages[port.Number];
        async Task<string> Fetch(string path) => await WebProbe.Fetch($"{page.Scheme}://{ip}:{port.Number}{path}") is { Status: 200 } r ? r.Body : "";
        string vendor = (device.Vendor ?? "").ToLowerInvariant(), names = string.Join(' ', device.Names.Values).ToLowerInvariant();
        var text = $"{page.Title} {page.Server} {names} {page.Start}".ToLowerInvariant();
        var services = f.Bonjour?.Services ?? [];
        if ((text.Contains("shelly") || services.Contains("_shelly._tcp")) && Shelly(await Fetch("/shelly")) is { } a) return a;
        if ((text.Contains("wled") || services.Contains("_wled._tcp")) && Wled(await Fetch("/json/info")) is { } b) return b;
        if (text.Contains("tasmota") && Tasmota(await Fetch("/cm?cmnd=Status%200")) is { } c) return c;
        if ((vendor.Contains("loxone") || text.Contains("loxone")) && Loxone(await Fetch("/jdev/cfg/api")) is { } l) return l;
        return vendor.Contains("espressif") || vendor.Contains("shelly") || vendor.Contains("allterco") ? Shelly(await Fetch("/shelly")) : null;
    }

    /// Hikvision verschlüsselt Modell und Seriennummer im Gerätenamen, z. B. „DS-2CD2386G2-ISU-SL20230101AAWR…“.
    public static string? HikvisionModel(string name)
    {
        var cut = Regex.Match(name, @"20\d{6}[A-Z]{2}");
        return name.StartsWith("DS-", StringComparison.OrdinalIgnoreCase) && cut.Success ? name[..cut.Index] : null;
    }
}

static class Snmp
{
    public sealed record SystemInfo(string? Description, string? Name);
    static readonly byte[] Base = [0x2B, 6, 1, 2, 1, 1];
    static byte[] Tlv(byte type, params byte[] body) => [type, (byte)body.Length, .. body];

    /// Lesende Anfrage nach Beschreibung und Name mit der üblichen Kennung „public“.
    public static readonly byte[] Request = MakeRequest();
    static byte[] MakeRequest()
    {
        byte[] Item(byte n) => Tlv(0x30, [.. Tlv(6, [.. Base, n, 0]), 5, 0]);
        var pdu = Tlv(0xA0, [.. Tlv(2, 0x2A), .. Tlv(2, 0), .. Tlv(2, 0), .. Tlv(0x30, [.. Item(1), .. Item(5)])]);
        return Tlv(0x30, [.. Tlv(2, 1), .. Tlv(4, "public"u8.ToArray()), .. pdu]);
    }

    public static SystemInfo? Parse(byte[] d)
    {
        List<(byte Type, int Start, int End)>? Children(int i, int end)
        {
            List<(byte, int, int)> list = [];
            while (i < end)
            {
                if (i + 2 > end) return null;
                var type = d[i]; int length = d[i + 1]; i += 2;
                if ((length & 0x80) != 0)
                {
                    var n = length & 0x7F;
                    if (n is < 1 or > 2 || i + n > end) return null;
                    length = 0; for (var k = 0; k < n; k++) length = length << 8 | d[i++];
                }
                if (i + length > end) return null;
                list.Add((type, i, i + length)); i += length;
            }
            return list;
        }
        if (Children(0, d.Length) is not [{ Type: 0x30 } top, ..] || Children(top.Start, top.End) is not [_, _, { Type: 0xA2 } p]
            || Children(p.Start, p.End) is not [_, _, _, var b] || Children(b.Start, b.End) is not { } bindings) return null;
        string? description = null, name = null;
        foreach (var (_, start, end) in bindings)
        {
            if (Children(start, end) is not [var oid, { Type: 4 } value]) continue;
            var text = Text.Words(Text.Utf8(d.AsSpan(value.Start, value.End - value.Start)).Replace('\0', ' '));
            if (text.Length == 0) continue;
            var id = d.AsSpan(oid.Start, oid.End - oid.Start);
            if (id.SequenceEqual((byte[])[.. Base, 1, 0])) description = Text.Clean(text, 120); else if (id.SequenceEqual((byte[])[.. Base, 5, 0])) name = Text.Clean(text, 60);
        }
        return description is null && name is null ? null : new(description, name);
    }
}

public sealed class WakeFailure(string message) : Exception(message)
{
    public const string NotLocal = "Wake-on-LAN funktioniert nur in einem Netz, mit dem dieser PC direkt verbunden ist.";
}

public static class WakeOnLan
{
    internal static byte[]? Packet(string mac)
    {
        var parts = mac.Split(':');
        if (parts.Length != 6 || !parts.All(p => byte.TryParse(p, System.Globalization.NumberStyles.HexNumber, null, out _))) return null;
        var bytes = parts.Select(p => Convert.ToByte(p, 16)).ToArray();
        return [.. Enumerable.Repeat((byte)255, 6), .. Enumerable.Repeat(bytes, 16).SelectMany(b => b)];
    }
    public static NetworkAdapter? AdapterFor(IPv4 ip, IEnumerable<NetworkAdapter> adapters) => adapters.FirstOrDefault(a => a.IsLocal && a.Network.Contains(ip));

    public static void Wake(string mac, IPv4 lastIp, IEnumerable<NetworkAdapter> adapters)
    {
        var packet = Packet(mac) ?? throw new WakeFailure("Für dieses Gerät ist keine feste MAC-Adresse bekannt.");
        var adapter = AdapterFor(lastIp, adapters) ?? throw new WakeFailure(WakeFailure.NotLocal);
        var sent = false;
        using var s = Net.Udp(adapter.Index);
        s.EnableBroadcast = true;
        for (var i = 0; i < 3; i++, Thread.Sleep(50))
            foreach (var target in new[] { adapter.Network.Broadcast, new IPv4(uint.MaxValue) })
                try { s.SendTo(packet, new System.Net.IPEndPoint(target.Address, 9)); sent = true; } catch (System.Net.Sockets.SocketException) { }
        if (!sent) throw new WakeFailure("Das Weckpaket konnte nicht gesendet werden. Prüfe die Netzwerkverbindung.");
    }
}

public static class Csv
{
    /// UTF-8 mit BOM, damit Excel Umlaute erkennt. Texte aus dem Netz dürfen keine Formeln auslösen.
    public static byte[] Make(IEnumerable<IEnumerable<string>> rows, char separator)
    {
        string Field(string t)
        {
            if (t.Length > 0 && "=+-@\t\r".Contains(t[0])) t = "'" + t;
            return t.IndexOfAny([separator, '"', '\n', '\r']) >= 0 ? "\"" + t.Replace("\"", "\"\"") + "\"" : t;
        }
        return Encoding.UTF8.GetBytes("\uFEFF" + string.Concat(rows.Select(r => string.Join(separator, r.Select(Field)) + "\r\n")));
    }
}
