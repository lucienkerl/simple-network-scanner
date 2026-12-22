using System.Text.Json.Serialization;

namespace ScanKit;

[JsonConverter(typeof(JsonStringEnumConverter<OpenWith>))]
public enum OpenWith { None, Http, Https, Ssh, Smb, Rdp, Vnc }

public static class OpenWithInfo
{
    public static bool IsWeb(this OpenWith o) => o is OpenWith.Http or OpenWith.Https;
    public static string Label(this OpenWith o) => o switch { OpenWith.None => L("Nothing"), OpenWith.Rdp => L("Remote Desktop"), _ => o.ToString().ToUpperInvariant() };
}

public sealed class PortEntry(string name, string ports, OpenWith openWith = OpenWith.None, string? signature = null, bool enabled = true)
{
    public string Name { get; set; } = name;
    public string Ports { get; set; } = ports;
    public OpenWith OpenWith { get; set; } = openWith;
    /// Text that a real web interface of this product contains. Otherwise the port alone would be just a hint.
    public string? Signature { get; set; } = signature;
    public bool Enabled { get; set; } = enabled;
    [JsonIgnore] public IntervalSet? Parsed { get { try { return InputParser.Ports(Ports); } catch (InputError) { return null; } } }
    public PortEntry Copy() => (PortEntry)MemberwiseClone();

    public static List<PortEntry> Defaults =>
    [
        new("Modbus", "502"), new("ESPHome", "6053"),
        new("Proxmox VE", "8006", OpenWith.Https, "proxmox"), new("Proxmox Backup Server", "8007", OpenWith.Https, "proxmox"),
        new("Synology DSM", "5000, 5001", OpenWith.Https, "synology|diskstation|syno"), new("Home Assistant", "8123", OpenWith.Http, "home assistant"),
        new("HTTP", "80, 8080", OpenWith.Http), new("HTTPS", "443, 8443", OpenWith.Https), new("SSH", "22", OpenWith.Ssh), new("SMB", "445", OpenWith.Smb),
        new("DNS", "53"), new("RTSP", "554"), new(L("Printing"), "631, 9100"), new("MQTT", "1883, 8883"), new(L("Remote Desktop"), "3389", OpenWith.Rdp), new(L("Screen Sharing"), "5900", OpenWith.Vnc)
    ];
}

public sealed record OpenPort(ushort Number, string Service, OpenWith OpenWith, string? Detail = null);

public enum Category { Esp, Modbus, Computer, Phone, Camera, Printer, Network, Other }
public static class CategoryInfo
{
    public static string Label(this Category c) => c switch
    {
        Category.Esp => "ESP", Category.Modbus => "Modbus TCP", Category.Computer => L("Computers"), Category.Phone => L("Mobile Devices"),
        Category.Camera => L("Cameras"), Category.Printer => L("Printers"), Category.Network => L("Networking"), _ => L("Other")
    };
}

/// Order = rank. A name given in the device itself counts most.
[JsonConverter(typeof(JsonStringEnumConverter<NameSource>))]
public enum NameSource { Own, Device, Mdns, Dns, Snmp, Upnp, NetBios, Modbus, Web }
public static class NameSourceInfo
{
    public static string Label(this NameSource s) => s switch
    {
        NameSource.Own => "Windows", NameSource.Mdns => "Bonjour", NameSource.Dns => "Router (DNS)", NameSource.Upnp => "UPnP", NameSource.NetBios => "NetBIOS",
        NameSource.Modbus => "Modbus", NameSource.Web => L("Web interface"), NameSource.Device => L("Device itself"), _ => "SNMP"
    };
}

/// Immutable once published: changes always go through `With`.
public sealed class Device(IPv4 ip)
{
    public static string UnknownKind => L("Unknown device");
    public IPv4 Ip { get; private set; } = ip;
    public string? Mac;
    public string? Vendor;
    public SortedDictionary<NameSource, string> Names = [];
    public List<OpenPort> Ports = [];
    public HashSet<string> Services = [];
    public List<string> Evidence = [];
    public List<Category> Categories = [Category.Other];
    public string Kind = UnknownKind;
    public string? Model, Firmware;
    /// Time at which all ports were checked.
    public DateTime? FullPortScan;
    /// Seconds
    public double? Latency;
    public bool AnsweredPing, InArp;
    public string Adapter = "";
    /// Identifier of the network for the history, e.g. MAC of the router.
    public string Network = "";

    public Device With(Action<Device> change)
    {
        var d = (Device)MemberwiseClone();
        d.Names = new(Names); d.Ports = [.. Ports]; d.Services = [.. Services]; d.Evidence = [.. Evidence]; d.Categories = [.. Categories];
        change(d);
        return d;
    }

    public void SetMac(string mac) { Mac = mac; Vendor = Vendors.IsRandom(mac) ? null : Vendors.Name(mac); }
    public bool IsRandomMac => Mac is not null && Vendors.IsRandom(Mac);
    public string Name => Names.Count > 0 ? Names.First().Value : Vendor is { } v ? L($"{v} device") : UnknownKind;
    public bool IsRouted => Network.StartsWith("vpn ");
    /// Key for the history: MAC, otherwise IP. Behind a router the MAC is only sometimes available, so the IP always counts there.
    public string Key => IsRouted ? Ip.ToString() : Mac ?? Ip.ToString();
    public bool Has(int port) => Ports.Any(p => p.Number == port);

    /// Takes over ports from a full check that a normal scan does not query at all.
    public Device KeepingPorts(Device old, IntervalSet scanned) => old.Key != Key || old.FullPortScan is null ? this : With(x =>
    {
        x.FullPortScan = old.FullPortScan;
        x.Ports = [.. Ports.Concat(old.Ports.Where(p => !scanned.Contains(p.Number) && !Has(p.Number))).OrderBy(p => p.Number)];
    });

    /// Matches service names ("Modbus") or port numbers ("502").
    public bool Speaks(string filter) => ushort.TryParse(filter, out var n) ? Has(n) : Ports.Any(p => p.Service == filter);
    public OpenPort? PrimaryPort => Ports.FirstOrDefault(p => p.OpenWith.IsWeb()) ?? Ports.FirstOrDefault(p => p.OpenWith != OpenWith.None);
}

public static class Vendors
{
    static readonly Lazy<Dictionary<string, string>> Table = new(() =>
    {
        var result = new Dictionary<string, string>(41_000);
        using var reader = new StreamReader(typeof(Vendors).Assembly.GetManifestResourceStream("oui.tsv")!);
        while (reader.ReadLine() is { } line) { var tab = line.IndexOf('\t'); if (tab > 0) result[line[..tab]] = line[(tab + 1)..]; }
        return result;
    });
    public static byte First(string mac) => byte.TryParse(mac.AsSpan(0, Math.Min(2, mac.Length)), System.Globalization.NumberStyles.HexNumber, null, out var b) ? b : (byte)0;
    /// Random MAC assigned by the device itself (e.g. "Private Wi-Fi Address").
    public static bool IsRandom(string mac) => (First(mac) & 2) != 0;
    public static bool IsGroup(string mac) => (First(mac) & 1) != 0;
    public static string? Name(string mac)
    {
        var hex = mac.Replace(":", "").ToUpperInvariant();
        return hex.Length >= 6 && Table.Value.TryGetValue(hex[..6], out var name) && !name.StartsWith("IEEE Registration") && name != "Private" ? name : null;
    }
    public static string Format(ReadOnlySpan<byte> b) => Convert.ToHexString(b) is var h && h.Length == 12 ? string.Join(":", Enumerable.Range(0, 6).Select(i => h.Substring(i * 2, 2))) : h;
}
