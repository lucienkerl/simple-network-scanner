using System.Text;
using System.Text.Json;
namespace ScanKit.Tests;

public class ParserTests
{
    [Fact] public void Addresses()
    {
        Assert.Equal(510, InputParser.Addresses("10.0.0.0/23").Count);
        Assert.Equal([new Interval(IPv4.Of("10.0.0.1").Raw, IPv4.Of("10.0.1.254").Raw)], InputParser.Addresses("10.0.1.77/23").Ranges);
        Assert.Equal(71, InputParser.Addresses("10.0.1.50-120").Count);
        Assert.Equal(208, InputParser.Addresses("10.0.1.50 - 10.0.2.1, 10.0.1.60").Count);
        Assert.Equal(1, InputParser.Addresses("192.168.1.5/32").Count);
        foreach (var bad in new[] { "", "abc", "10.0.0", "10.0.0.256", "10.0.0.0/33", "10.0.0.0/8", "0.0.0.0/0", "10.0.0.9-3", "10.0.0.0/24/1", "10.0.0.1-", "+1.2.3.4", "10.0.0.0/+4" }) Assert.Throws<InputError>(() => InputParser.Addresses(bad));
    }
    [Fact] public void Ports()
    {
        Assert.Equal(13, InputParser.Ports("80, 443,9000-9010").Count); Assert.True(InputParser.Ports("").IsEmpty);
        foreach (var bad in new[] { "0", "65536", "20-10", "a", "80-", "-80", "1-2-3" }) Assert.Throws<InputError>(() => InputParser.Ports(bad));
        Assert.All(PortEntry.Defaults, e => Assert.False(e.Parsed!.IsEmpty));
    }
}

public class ProtocolTests
{
    static byte[] B(string s) => Encoding.UTF8.GetBytes(s);
    [Fact] public void DnsPointerWithCompression()
    {
        var q = DnsMessage.Query([(DnsMessage.ReverseName(IPv4.Of("10.0.1.87")), DnsMessage.PTR)], 7); q[2] = 0x81; q[7] = 1;
        byte[] d = [.. q, 0xC0, 12, 0, 12, 0, 1, 0, 0, 0, 60, 0, 9, 3, .. B("esp"), 3, .. B("lan"), 0];
        Assert.Equal("esp.lan", DnsMessage.Parse(d)[0].Ptr!.ToString());
    }
    [Fact] public void BrokenInputDoesNotCrash()
    {
        Assert.Empty(DnsMessage.Parse([0, 0, 0x80, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 12])); // Schleife
        for (var n = 0; n < 20_000; n++)
        {
            var d = new byte[Random.Shared.Next(0, 120)]; Random.Shared.NextBytes(d);
            NetBios.Parse(d); Modbus.Parse(d); Modbus.SunSpec(d); Snmp.Parse(d); Identify.EspHome(d);
            if (d.Length > 7) { d[2] |= 0x80; d[4] = 0; d[5] = 1; d[6] = 0; }
            DnsMessage.Parse(d);
        }
    }
    [Fact] public void ModbusIdentity()
    {
        Assert.Equal(new Modbus.Identity("WAGO", "750"), Modbus.Parse([0, 1, 0, 0, 0, 18, 1, 0x2B, 0x0E, 1, 1, 0, 0, 2, 0, 4, .. B("WAGO"), 1, 3, .. B("750")]));
        Assert.Equal(new Modbus.Identity(), Modbus.Parse([0, 1, 0, 0, 0, 3, 1, 0xAB, 1])); Assert.Null(Modbus.Parse(B("HTTP/1.1 400")));
    }
    [Fact] public void SunSpec()
    {
        static byte[] Pad(string t, int n) => [.. B(t), .. new byte[n - t.Length]];
        byte[] data = [.. B("SunS"), 0, 1, 0, 66, .. Pad("Fronius", 32), .. Pad("Symo 10.0-3-M", 32), .. Pad("", 16), .. Pad("3.2", 16)];
        Assert.Equal(new Modbus.Identity("Fronius", "Symo 10.0-3-M", "3.2"), Modbus.SunSpec([0, 1, 0, 0, 0, 107, 1, 3, 104, .. data])); Assert.Null(Modbus.SunSpec([0, 1, 0, 0, 0, 3, 1, 0x83, 2]));
    }
    [Fact] public void Html() => Assert.Equal("A & B", WebProbe.Title("<html><TITLE lang=de>\n A &amp; B </TITLE>"));
    [Fact] public void VendorTable()
    {
        Assert.Equal("Espressif", Vendors.Name("24:6F:28:A1:B2:0C")); Assert.True(Vendors.IsRandom("7A:1C:E9:40:D3:58")); Assert.False(Vendors.IsRandom("24:6F:28:A1:B2:0C"));
    }
}

public class ClassifierTests
{
    static Device Make(string mac, params (int, string)[] ports) { var d = new Device(IPv4.Of("10.0.0.5")); d.SetMac(mac); d.Ports = [.. ports.Select(p => new OpenPort((ushort)p.Item1, p.Item2, OpenWith.None))]; return d; }
    static Device Apply(Device d, Findings? f = null) { Classifier.Apply(f ?? new(), d); return d; }
    static WebPage Page(string title) => new("https", 200, title, null, "");

    [Fact] public void Basics()
    {
        var esp = Apply(Make("24:6F:28:A1:B2:0C", (6053, "ESPHome"))); Assert.Equal([Category.Esp], esp.Categories); Assert.Equal("ESP mit ESPHome", esp.Kind);
        Assert.Equal([Category.Modbus], Apply(Make("00:30:DE:42:0B:6A", (502, "Modbus")), new() { Modbus = new() }).Categories);
        var nas = Apply(Make("00:11:32:7B:90:2D", (445, "SMB"), (631, "Drucken"), (5001, "Synology DSM"))); Assert.Equal([Category.Computer], nas.Categories); Assert.Equal("Synology DSM", nas.Kind);
        var vm = Apply(Make("BC:24:11:00:00:01", (22, "SSH"), (9100, "Port 9100"))); Assert.Equal([Category.Computer], vm.Categories); Assert.Equal("Virtuelle Maschine", vm.Kind);
        Assert.Equal([Category.Printer], Apply(Make("9C:AE:D3:00:00:01", (445, "SMB"), (631, "Drucken"), (9100, "Drucken"))).Categories);
        var own = Make("00:11:32:7B:90:2D", (445, "SMB"), (3389, "Remotedesktop")); own.Names[NameSource.Own] = "PC"; Assert.Equal("Dieser PC", Apply(own).Kind); Assert.Equal([Category.Computer], own.Categories);
    }
    [Fact] public void RoutedDevices()
    {
        Device Routed(string name, (int, string)[] ports, string? title = null)
        {
            var d = new Device(IPv4.Of("172.20.30.9")); d.Names[NameSource.Dns] = name; d.Ports = [.. ports.Select(p => new OpenPort((ushort)p.Item1, p.Item2, OpenWith.None))];
            var f = new Findings(); if (title is not null) f.Pages[443] = Page(title);
            return Apply(Apply(d, f), f);
        }
        Assert.Equal([Category.Network], Routed("USW-48-PoE", [(22, "SSH")]).Categories); Assert.Equal([Category.Network], Routed("U7ProMeeting", [(22, "SSH")]).Categories);
        Assert.Equal("UniFi-Konsole", Routed("unifi", [(53, "DNS")], "UniFi OS").Kind);
        Assert.Equal([Category.Computer], Routed("NVR", [(554, "RTSP"), (5000, "Synology DSM")]).Categories); Assert.Equal([Category.Camera], Routed("cam", [(554, "RTSP")]).Categories);
        var loxone = Routed("ae504F94000002", [(22, "SSH")]); Assert.Equal(("Loxone Electronics", "Loxone-Gerät"), (loxone.Vendor, loxone.Kind)); Assert.Equal([Category.Other], loxone.Categories);
        Assert.Null(Routed("DS-2CD2386G2-ISU-SL20230101AAWRFA1234567", [(554, "RTSP")]).Vendor); Assert.Equal([Category.Computer], Routed("signal-lamp-18", [(22, "SSH")]).Categories);
    }
    [Fact] public void BonjourModels()
    {
        static Device Kind(string model, string? vendor) => Apply(new Device(IPv4.Of("10.0.0.5")) { Mac = "00:00:00:00:00:01", Vendor = vendor }, new() { Bonjour = new() { Txt = { ["_airplay._tcp"] = new() { ["model"] = model } } } });
        Assert.Equal("Apple TV", Kind("AppleTV14,1", "Apple").Kind); Assert.Equal([Category.Computer], Kind("Mac16,6", null).Categories); Assert.Equal([Category.Computer], Kind("MacBookPro18,1", "Apple").Categories);
        Assert.NotEqual("Apple TV", Kind("AppleTV3,2", "Amazon Technologies").Kind); Assert.Null(Kind("MacSamba", "Loxone Electronics").Model);
    }
    [Fact] public void NamesAndFilter()
    {
        Assert.Equal("pve1", ScanEngine.WebName(new() { [8006] = Page("pve1 - Proxmox Virtual Environment") })); Assert.Null(ScanEngine.WebName(new() { [80] = Page("Webinterface") }));
        var d = Make("00:30:DE:42:0B:6A", (502, "Modbus")); Assert.True(d.Speaks("502") && d.Speaks("Modbus") && !d.Speaks("50"));
    }
}

public class HistoryTests
{
    static readonly IntervalSet Net24 = InputParser.Addresses("10.0.0.0/24");
    static Device D(string? mac, string ip, string network = "n") => new(IPv4.Of(ip)) { Mac = mac, Network = network };
    static ScanHistory Reload(ScanHistory h) => JsonSerializer.Deserialize<ScanHistory>(JsonSerializer.Serialize(h))!;

    [Fact] public void OnlyNewAfterBaseline()
    {
        Device a = D("AA", "10.0.0.2"), b = D("BB", "10.0.0.3"), c = D("CC", "10.0.1.9"); var h = new ScanHistory();
        h.Record([a], Net24, true); Assert.False(h.IsNew(a)); // erster Scan: kein Vergleich
        h.Record([a, b, c], Net24, true); Assert.True(h.IsNew(b)); Assert.False(h.IsNew(a)); Assert.False(h.IsNew(c)); // c liegt außerhalb des bisherigen Bereichs
        h.Record([a, b], Net24, true); Assert.True(h.IsNew(b)); // bleibt in dieser Sitzung neu
        var next = Reload(h); next.Record([a, b, D("AA", "10.0.0.77")], Net24, true);
        Assert.False(next.IsNew(b)); Assert.NotNull(next.Baseline("n")); Assert.False(next.IsNew(D("AA", "10.0.0.77"))); // neue IP, gleiches Gerät
    }
    [Fact] public void MissingMacIsNotNew()
    {
        var h = new ScanHistory(); h.Record([D("AA", "10.0.0.2")], Net24, true);
        var bare = D(null, "10.0.0.2"); h.Record([bare], Net24, false); Assert.False(h.IsNew(bare)); Assert.Null(h.Known(bare));
        bare = D(null, "10.0.0.2", "vpn 10.0.0.0/24"); h.Record([bare], Net24, true); Assert.NotNull(h.Known(bare)); // geroutet: dort zählt die IP
    }
    [Fact] public void RemembersFoundNames()
    {
        var h = new ScanHistory(); var full = D("AA", "10.0.0.2"); full.Names = new() { [NameSource.Mdns] = "wled-livingroom", [NameSource.Web] = "WLED" }; h.Record([full], Net24, true);
        var weak = D("AA", "10.0.0.2"); weak.Names[NameSource.Web] = "WLED"; h = Reload(h); h.Record([weak], Net24, true); Assert.Equal("wled-livingroom", h.Completed(weak).Name);
        weak.Names[NameSource.Dns] = "neu"; Assert.Equal("neu", h.Completed(weak).Name); Assert.Empty(h.Completed(D("BB", "10.0.0.3")).Names); // aktueller Name aus dem Netz gewinnt
    }
    [Fact] public void CancelledScanSetsNoBaseline() { var h = new ScanHistory(); h.Record([D("AA", "10.0.0.2")], Net24, false); h.Record([D("BB", "10.0.0.3")], Net24, true); Assert.False(h.IsNew(D("BB", "10.0.0.3"))); }
    [Fact] public void MissingNotesAndRoutedKeys()
    {
        var h = new ScanHistory(); Device a = D("AA:00:00:00:00:01", "10.0.0.2"), b = D("AA:00:00:00:00:02", "10.0.0.3");
        h.Record([a, b], Net24, true); h.SetNote(b, "Keller"); Assert.Equal(["Keller"], Reload(h).MissingFrom([a], Net24).Select(m => m.Note));
        Assert.Empty(h.MissingFrom([a, b], Net24)); Assert.Empty(h.MissingFrom([a], InputParser.Addresses("10.0.0.50")));
        // Geroutet: Eine nur manchmal lesbare MAC darf das Gerät nicht neu erscheinen lassen.
        h.Record([D(null, "10.0.0.9", "vpn x")], Net24, true); var known = D("AA:00:00:00:00:09", "10.0.0.9", "vpn x"); h.Record([known], Net24, true); Assert.False(h.IsNew(known));
    }
    [Fact] public void FullPortScanSurvivesRescan()
    {
        var old = D("AA", "10.0.0.2"); old.FullPortScan = DateTime.Now; old.Ports = [.. new[] { 22, 80, 1880 }.Select(n => new OpenPort((ushort)n, "x", OpenWith.None))];
        var next = D("AA", "10.0.0.7"); next.Ports = [new(80, "HTTP", OpenWith.Http)];
        Assert.Equal([80, 1880], next.KeepingPorts(old, InputParser.Ports("22, 80")).Ports.Select(p => (int)p.Number)); // 22 wurde geprüft und ist zu
    }
}

public class IdentifyTests
{
    [Fact] public void Shelly()
    {
        Assert.Equal(new ProductInfo("Shelly Pro3EM", "Shelly", "Wärmepumpe", "SPEM-003CEBEU", "1.4.4", "A0:DD:6C:00:00:01"), Identify.Shelly("""{"name":"Wärmepumpe","mac":"A0DD6C000001","model":"SPEM-003CEBEU","gen":2,"ver":"1.4.4","app":"Pro3EM"}"""));
        var one = Identify.Shelly("""{"type":"SHSW-25","mac":"E8DB84AABBCC","auth":true,"fw":"20230913-112234/v1.14.0-gcb84623"}""")!; Assert.Equal(("Shelly SHSW-25", "v1.14.0", null), (one.Kind, one.Firmware, one.Name));
        Assert.Null(Identify.Shelly("<html>")); Assert.Null(Identify.Shelly("""{"mac":"E8DB84AABBCC"}""")); Assert.Null(Identify.Shelly("[1]")); Assert.Null(Identify.Shelly("""{"mac":5,"gen":2}"""));
    }
    [Fact] public void WledTasmotaLoxone()
    {
        Assert.Equal(new ProductInfo("WLED mit 60 LEDs", "WLED", null, "ESP32", "0.15.0", "24:6F:28:00:00:02"), Identify.Wled("""{"ver":"0.15.0","leds":{"count":60},"name":"WLED","arch":"esp32","mac":"246f28000002","brand":"WLED"}"""));
        var t = Identify.Tasmota("""{"Status":{"DeviceName":"Pumpe","FriendlyName":["Tasmota"]},"StatusFWR":{"Version":"14.2.0(tasmota)","Hardware":"ESP8266EX"},"StatusNET":{"Mac":"FC:B4:67:00:00:01"}}""")!; Assert.Equal(("Pumpe", "14.2.0", "FC:B4:67:00:00:01"), (t.Name, t.Firmware, t.Mac));
        var l = Identify.Loxone("""{"LL": { "control": "dev/cfg/api", "value": "{'snr': '50:4F:94:00:00:01', 'version':'14.5.12.7'}", "Code": "200"}}""")!; Assert.Equal(("50:4F:94:00:00:01", "14.5.12.7"), (l.Mac, l.Firmware));
    }
    [Fact] public void EspHomeHello()
    {
        static byte[] Field(int n, string t) => [(byte)(n << 3 | 2), (byte)t.Length, .. Encoding.UTF8.GetBytes(t)];
        byte[] body = [8, 1, 16, 10, .. Field(3, "esphome v2024.12.1"), .. Field(4, "garage")]; var info = Identify.EspHome([0, (byte)body.Length, 2, .. body])!;
        Assert.Equal(("garage", "2024.12.1"), (info.Name, info.Firmware)); Assert.Null(Identify.EspHome([1, 0, 5])); Assert.Null(Identify.EspHome([0, 200, 2, 26]));
    }
    [Fact] public void SnmpReply()
    {
        static byte[] Tlv(byte t, params byte[] b) => [t, (byte)b.Length, .. b];
        static byte[] Item(byte n, string v) => Tlv(0x30, [.. Tlv(6, 0x2B, 6, 1, 2, 1, 1, n, 0), .. Tlv(4, Encoding.UTF8.GetBytes(v))]);
        var pdu = Tlv(0xA2, [.. Tlv(2, 42), .. Tlv(2, 0), .. Tlv(2, 0), .. Tlv(0x30, [.. Item(1, "USW-48, Switch"), .. Item(5, "keller")])]); var reply = Tlv(0x30, [.. Tlv(2, 1), .. Tlv(4, "public"u8.ToArray()), .. pdu]);
        Assert.Equal(new Snmp.SystemInfo("USW-48, Switch", "keller"), Snmp.Parse(reply)); for (var n = 0; n < reply.Length; n++) Snmp.Parse(reply[..n]); Assert.Null(Snmp.Parse(Snmp.Request));
    }
    [Fact] public void WakePacket()
    {
        var p = WakeOnLan.Packet("AA:BB:CC:DD:EE:0F")!; Assert.Equal(102, p.Length); Assert.All(p[..6], b => Assert.Equal(255, b)); Assert.Equal([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x0F], p[^6..]); Assert.Null(WakeOnLan.Packet("10.0.0.1"));
        Assert.Equal("10.0.1.255", new Cidr(IPv4.Of("10.0.1.9"), 23).Broadcast.ToString());
    }
    [Fact] public void CsvText() => Assert.Equal("\uFEFFName;Notiz\r\n'=1+1;\"a;b \"\"c\"\"\nd\"\r\n", Encoding.UTF8.GetString(Csv.Make([["Name", "Notiz"], ["=1+1", "a;b \"c\"\nd"]], ';')));
    [Fact] public void Hikvision() { Assert.Equal("DS-2CD2386G2-ISU-SL", Identify.HikvisionModel("DS-2CD2386G2-ISU-SL20230101AAWRAC1234567")); Assert.Null(Identify.HikvisionModel("DS-1")); }
}
