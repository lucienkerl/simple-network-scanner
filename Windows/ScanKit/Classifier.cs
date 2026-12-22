using System.Text.RegularExpressions;

namespace ScanKit;

/// Alles, was über ein Gerät gesammelt wurde, bevor es eingeordnet wird.
sealed class Findings
{
    public BonjourInfo? Bonjour;
    public UPnP.Description? Upnp;
    public Dictionary<int, WebPage> Pages = [];
    public string? Banner;
    public Modbus.Identity? Modbus;
    public bool IsRouter;
    public ProductInfo? Product;
    public Snmp.SystemInfo? Snmp;
}

static class Classifier
{
    /// Produkte, die sich an Titel, Name oder UPnP-Angaben eindeutig erkennen lassen.
    static readonly (string Pattern, string Kind, Category? Category)[] Products =
    [
        (@"remote console on lan|venus os|\bvenus\b", "Victron GX (Venus OS)", null), (@"fritz!?box", "FRITZ!Box", Category.Network), (@"\bopenwrt\b|\bluci\b", "OpenWrt-Router", Category.Network),
        (@"\b(opnsense|pfsense)\b", "Firewall", Category.Network), (@"\brouteros\b|\bmikrotik\b", "MikroTik-Gerät", Category.Network), (@"home ?assistant", "Home Assistant", Category.Computer), (@"loxberry", "LoxBerry", Category.Computer),
        (@"pi-?hole", "Pi-hole", Category.Computer), (@"adguard", "AdGuard Home", Category.Computer), (@"homebridge", "Homebridge", Category.Computer), (@"iobroker", "ioBroker", Category.Computer), (@"node-red", "Node-RED", Category.Computer),
        (@"\b(octoprint|mainsail|fluidd|klipper)\b", "3D-Drucker-Steuerung", Category.Computer), (@"philips hue|hue bridge", "Philips Hue Bridge", null), (@"homematic|\bccu[23]\b", "Homematic-Zentrale", null),
        (@"\bsonos\b", "Sonos", null), (@"magicmirror", "MagicMirror", Category.Computer)
    ];

    static (string Kind, Category Category)? AppleKind(string model)
    {
        foreach (var (prefix, kind, category) in new[] { ("iPhone", "iPhone", Category.Phone), ("iPad", "iPad", Category.Phone), ("AppleTV", "Apple TV", Category.Other), ("AudioAccessory", "HomePod", Category.Other), ("Mac", "Mac", Category.Computer), ("iMac", "iMac", Category.Computer) })
            if (Regex.IsMatch(model, $@"^{prefix}(Book|mini|Pro|Air)*\d")) return (kind, category);
        return null;
    }

    public static string? VendorFromName(string name)
    {
        var m = Regex.Match(name, "[0-9A-Fa-f]{12}(?![0-9A-Za-z])");
        // Reine Ziffernfolgen sind eher Seriennummern oder Datumsangaben.
        return m.Success && m.Value.Any(char.IsLetter) && !Vendors.IsRandom(m.Value) ? Vendors.Name(m.Value) : null;
    }

    public static void Apply(Findings f, Device d)
    {
        var services = f.Bonjour?.Services ?? [];
        // Hinter einem Router ist keine MAC sichtbar. Manche Geräte tragen sie aber im Namen, z. B. „ae504F94000002“.
        if (d.Mac is null && d.Vendor is null) d.Vendor = d.Names.Values.Select(VendorFromName).FirstOrDefault(v => v is not null);
        var vendor = (d.Vendor ?? "").ToLowerInvariant();
        var titles = string.Join(' ', f.Pages.Values.Select(p => p.Title).Where(t => t is not null));
        var names = string.Join(' ', d.Names.Values).ToLowerInvariant();
        var hay = $"{titles} {names} {f.Upnp?.Model} {f.Upnp?.Maker} {f.Snmp?.Description}".ToLowerInvariant();
        bool Has(int port) => d.Has(port);
        bool VendorIs(params string[] list) => list.Any(vendor.Contains);
        bool Matches(string pattern) => Regex.IsMatch(hay, pattern);
        bool IsServerPort(OpenPort p) => p.Service.StartsWith("Proxmox") || p.Service.StartsWith("Synology");
        d.Services = services;

        List<string> why = []; List<Category> kinds = []; string? kind = null;
        if (d.IsRandomMac) why.Add("Zufällige MAC-Adresse, Hersteller verborgen");
        else if (d.Vendor is { } v) why.Add(d.Mac is null ? $"Hersteller laut MAC im Namen: {v}" : $"Hersteller laut MAC: {v}");

        string? Txt(string service, string key) => f.Bonjour?.Txt.GetValueOrDefault(service)?.GetValueOrDefault(key);
        var bonjourText = Txt("_device-info._tcp", "model") ?? Txt("_airplay._tcp", "model") ?? Txt("_googlecast._tcp", "md") ?? Txt("_ipp._tcp", "ty") ?? Txt("_hap._tcp", "md");
        // Samba meldet Platzhalter, damit der Finder ein Symbol zeigt.
        var bonjourModel = bonjourText is not null && new[] { "MacSamba", "Xserve", "RackMac", "TimeCapsule" }.Any(bonjourText.StartsWith) ? null : bonjourText;
        var hikvision = d.Names.Values.Select(Identify.HikvisionModel).FirstOrDefault(m => m is not null);
        d.Model = f.Product?.Model ?? hikvision ?? f.Modbus?.Product ?? f.Upnp?.Model ?? bonjourModel;
        d.Firmware = f.Product?.Firmware ?? Txt("_esphomelib._tcp", "version") ?? f.Modbus?.Revision;
        // AirPlay-Empfänger anderer Hersteller geben sich als Apple TV aus.
        var apple = bonjourModel is not null && (vendor.Length == 0 || vendor.Contains("apple")) ? AppleKind(bonjourModel) : null;
        (string Kind, Category? Category)? product = Products.Where(p => Matches(p.Pattern)).Select(p => ((string, Category?)?)(p.Kind, p.Category)).FirstOrDefault();

        // ESP
        var firmware = services.Contains("_esphomelib._tcp") || Has(6053) ? "ESPHome"
            : services.Contains("_wled._tcp") || Matches(@"\bwled\b") ? "WLED"
            : services.Contains("_shelly._tcp") || Matches(@"\bshelly") ? "Shelly"
            : Matches("tasmota") ? "Tasmota" : null;
        if (vendor.Contains("espressif") || firmware is not null || Matches(@"\besp[-_]?(32|8266|[0-9a-f]{6})"))
        {
            kinds.Add(Category.Esp);
            kind = f.Product is { Source: "Shelly" or "WLED" or "Tasmota" or "ESPHome" } p ? p.Kind : firmware is null ? "ESP, Firmware unbekannt" : firmware == "Shelly" ? "Shelly" : $"ESP mit {firmware}";
            if (services.Contains("_esphomelib._tcp")) why.Add("Bonjour meldet ESPHome"); else if (Has(6053)) why.Add("Port 6053 (ESPHome) ist offen");
            if (services.Contains("_wled._tcp")) why.Add("Bonjour meldet WLED");
            if (Txt("_esphomelib._tcp", "board") is { } board) why.Add($"Board: {board}");
        }
        // Modbus
        if (f.Modbus is { } modbus)
        {
            kinds.Add(Category.Modbus);
            var label = string.Join(' ', new[] { modbus.Vendor, modbus.Product }.Where(t => !string.IsNullOrEmpty(t)));
            kind ??= label.Length > 0 ? label : product?.Kind ?? "Modbus-TCP-Gerät";
            why.Add(label.Length == 0 ? "Antwortet auf Modbus-Anfragen" : $"Modbus-Kennung: {label}");
        }
        else if (Has(502))
        {
            kinds.Add(Category.Modbus); kind ??= product?.Kind ?? "Vermutlich Modbus TCP";
            why.Add("Port 502 (Modbus) ist offen");
        }
        // Router und Netzwerktechnik
        var isUniFiOS = titles.Contains("UniFi OS", StringComparison.OrdinalIgnoreCase);
        var isUniFi = isUniFiOS || Matches(@"\b(usw|uap|udm|uxg|ucg)-|\bu[67][ -]?(pro|lr|lite|plus|mesh|iw|enterprise|outdoor)");
        if (f.IsRouter) { kinds.Add(Category.Network); kind ??= (product?.Category == Category.Network ? product?.Kind : null) ?? (isUniFi ? "UniFi-Router" : "Router"); why.Add("Ist der Router dieses Netzes"); }
        else if (VendorIs("ubiquiti", "avm ", "mikrotik", "tp-link", "netgear", "zyxel", "cisco", "aruba", "d-link", "lancom", "ruckus", "juniper")) { kinds.Add(Category.Network); kind ??= "Netzwerkgerät"; }
        else if (isUniFi) { kinds.Add(Category.Network); kind ??= isUniFiOS ? "UniFi-Konsole" : "UniFi-Gerät"; why.Add("Name oder Weboberfläche von UniFi"); }
        if (product?.Category == Category.Network && !kinds.Contains(Category.Network)) { kinds.Add(Category.Network); kind ??= product?.Kind; }
        if (f.Snmp?.Description is { } text && !kinds.Contains(Category.Network) && Regex.IsMatch(text, @"\b(switch|router|access point|firewall|gateway)\b", RegexOptions.IgnoreCase)) { kinds.Add(Category.Network); kind ??= "Netzwerkgerät"; }
        // Kameras. Ein NAS mit Videoaufzeichnung bietet ebenfalls einen Videostream an.
        var isServer = d.Ports.Any(IsServerPort);
        if (Has(554) && !isServer || services.Contains("_axis-video._tcp") || VendorIs("reolink", "hikvision", "dahua", "axis comm", "amcrest"))
        {
            kinds.Add(Category.Camera); kind ??= hikvision is not null ? "Hikvision-Kamera" : "Kamera";
            if (Has(554)) why.Add("Port 554 (Videostream) ist offen");
        }
        if (hikvision is not null && !kinds.Contains(Category.Camera) && !isServer) { kinds.Add(Category.Camera); kind ??= "Hikvision-Gerät"; }
        // Mobilgeräte
        var isPhone = apple?.Category == Category.Phone || services.Contains("_apple-mobdev2._tcp") || Regex.IsMatch(names, @"\b(iphone|ipad|android|galaxy|pixel)");
        if (isPhone) { kinds.Add(Category.Phone); kind ??= apple?.Kind ?? "Mobilgerät"; why.Add("Name oder Bonjour-Dienst eines Mobilgeräts"); }
        // Computer und Server
        var isLoxone = VendorIs("loxone");
        if (isLoxone) kind ??= (f.Product?.Source == "Loxone" ? f.Product.Kind : null) ?? f.Upnp?.Model ?? "Loxone-Gerät";
        var isOwn = d.Names.ContainsKey(NameSource.Own);
        var isMac = apple?.Category == Category.Computer || Regex.IsMatch(names, @"(macbook|imac|mac-?mini|mac-?studio|\bmbp\b)");
        if (isOwn) kind = "Dieser PC"; else if (isMac) kind ??= "Mac";
        var isVM = VendorIs("proxmox", "vmware", "parallels", "qemu", "xensource");
        var isComputer = !isLoxone && (product?.Category == Category.Computer || isOwn || isMac || isVM || Has(445) || Has(3389) || Has(5900) || services.Contains("_workstation._tcp")
            || VendorIs("synology", "qnap", "raspberry", "proxmox") || isServer || Has(22) && kinds.Count == 0);
        // Drucker. Computer geben Drucker frei und zählen deshalb nicht.
        // Port 9100 nutzt auch die Serverüberwachung „node_exporter“, mit SSH ist es daher kein Drucker.
        var offersPrinting = Has(9100) || Has(631) || services.Contains("_pdl-datastream._tcp") || services.Contains("_ipp._tcp");
        if (offersPrinting && !isOwn && !isMac && !Has(22) && !Has(5000) && !Has(5001)) { kinds.Add(Category.Printer); kind ??= "Drucker"; why.Add("Bietet einen Druckdienst an"); }
        else if (isComputer && !isPhone && !kinds.Contains(Category.Esp) && !kinds.Contains(Category.Camera) && (!kinds.Contains(Category.Network) || !f.IsRouter && (Has(445) || Has(3389))))
        {
            kinds.Add(Category.Computer);
            kind = (isOwn ? kind : null) ?? d.Ports.FirstOrDefault(IsServerPort)?.Service ?? product?.Kind ?? kind ?? (VendorIs("raspberry") ? "Raspberry Pi" : isVM ? "Virtuelle Maschine" : "Computer oder Server");
        }
        if (kinds.Count == 0) kind ??= product?.Kind ?? apple?.Kind ?? f.Product?.Kind;
        if (f.Product is { } info) why.Add($"{info.Source} meldet: {info.Kind}" + (info.Firmware is { } fw ? $", Version {fw}" : ""));
        if (hikvision is not null) why.Add($"Modell laut Name: {hikvision}");
        if (f.Product is null && bonjourModel is not null) why.Add($"Bonjour meldet Modell: {bonjourModel}");
        if (f.Snmp?.Description is { } s) why.Add($"SNMP meldet: {s}");
        var pages = f.Pages.OrderBy(p => p.Key).ToList();
        if (pages.Select(p => p.Value.Certificate).FirstOrDefault(c => c is not null) is { } certificate) why.Add($"Zertifikat ausgestellt für: {certificate}");
        if (f.Upnp?.Model is { } model) { why.Add("UPnP meldet: " + (f.Upnp.Maker is { } maker ? maker + " " : "") + model); if (kinds.Count == 0) kind ??= model; }
        foreach (var (port, page) in pages) if (page.Title is { } title) { why.Add($"Weboberfläche auf Port {port}: „{title}“"); break; }
        if (f.Banner is { } banner) why.Add($"SSH meldet: {banner}");
        if (d.Names.Count > 0 && !isOwn) why.Add($"Name von: {d.Names.Keys.First().Label()}");
        why.Add(d.AnsweredPing ? "Antwortet auf Ping" : d.Ports.Count > 0 ? "Kein Ping, aber offene Ports" : d.InArp ? "Kein Ping, nur über ARP gefunden" : "Kein Ping, lehnt aber Verbindungen ab");

        d.Evidence = why;
        d.Categories = kinds.Count == 0 ? [Category.Other] : kinds;
        d.Kind = kind ?? (d.IsRandomMac ? "Gerät mit privater Adresse" : "Unbekannter Gerätetyp");
    }
}
