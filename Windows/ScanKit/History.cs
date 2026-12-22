using System.Text.Json.Serialization;

namespace ScanKit;

public sealed class KnownDevice
{
    public DateTime FirstSeen { get; set; }
    public DateTime LastSeen { get; set; }
    public IPv4 LastIp { get; set; }
    public string? CustomName { get; set; }
    public string? Note { get; set; }
    /// Zuletzt im Netz gefundener Name. Hilft, wenn ein Gerät bei einem Scan nicht auf Bonjour oder DNS antwortet.
    public string? FoundName { get; set; }
    public NameSource? FoundSource { get; set; }
}

public sealed class NetworkHistory
{
    public DateTime? LastScan { get; set; }
    /// Bereits vollständig gescannte Adressen. Nur dort kann ein Gerät „neu“ sein.
    public IntervalSet Covered { get; set; } = new();
    public Dictionary<string, KnownDevice> Devices { get; set; } = [];
}

/// Verlauf je Netz. „Neu“ heißt: in einem schon gescannten Bereich noch nie gesehen.
/// Einmal als neu erkannte Geräte bleiben es bis zum Beenden der App.
public sealed class ScanHistory
{
    [JsonInclude] public Dictionary<string, NetworkHistory> Networks { get; private set; } = [];
    readonly HashSet<string> sessionNew = [];
    readonly Dictionary<string, DateTime> comparedWith = [];

    static string Id(Device d) => d.Network + "|" + d.Key;
    public bool IsNew(Device d) => sessionNew.Contains(Id(d));
    public KnownDevice? Known(Device d) => Networks.GetValueOrDefault(d.Network)?.Devices.GetValueOrDefault(d.Key);
    /// Sucht eine MAC-Adresse in allen Netzen, zuletzt gesehene zuerst.
    public KnownDevice? Known(string mac) => Networks.Values.Select(n => n.Devices.GetValueOrDefault(mac)).Where(k => k is not null).MaxBy(k => k!.LastSeen);
    /// Zeitpunkt des Scans, mit dem in dieser Sitzung verglichen wird.
    public DateTime? Baseline(string network) => comparedWith.TryGetValue(network, out var d) ? d : null;
    [JsonIgnore] public DateTime? LastScan => Networks.Values.Max(n => n.LastScan);

    public void Record(IEnumerable<Device> devices, IntervalSet addresses, bool completed, DateTime? at = null)
    {
        var date = at ?? DateTime.Now;
        foreach (var group in devices.Where(d => d.Network.Length > 0).GroupBy(d => d.Network))
        {
            if (!Networks.TryGetValue(group.Key, out var entry)) Networks[group.Key] = entry = new();
            if (entry.LastScan is { } last) comparedWith.TryAdd(group.Key, last);
            foreach (var d in group)
            {
                // Lokale Geräte ohne MAC (etwa nach einem Abbruch) sind nicht wiederzuerkennen und dürfen nicht als neu gelten.
                if (d.Mac is not null || d.IsRouted)
                {
                    if (entry.Devices.TryGetValue(d.Key, out var known)) { known.LastSeen = date; known.LastIp = d.Ip; }
                    else
                    {
                        entry.Devices[d.Key] = new() { FirstSeen = date, LastSeen = date, LastIp = d.Ip };
                        if (entry.Covered.Contains(d.Ip.Raw)) sessionNew.Add(Id(d));
                    }
                }
                if (d.Names.Count > 0 && d.Names.First() is { Key: < NameSource.Modbus } best && entry.Devices.TryGetValue(d.Key, out var k)) { k.FoundName = best.Value; k.FoundSource = best.Key; }
            }
            if (completed) { entry.LastScan = date; entry.Covered = entry.Covered.Union(addresses); }
        }
    }

    /// Ergänzt einen früher gefundenen Namen, wenn dieser Scan nur einen Titel der Weboberfläche oder gar keinen Namen ergab.
    public Device Completed(Device d)
    {
        if (d.Mac is null && !d.IsRouted || d.Names.Keys.Any(k => k < NameSource.Modbus) || Known(d) is not { FoundName: { } name, FoundSource: { } source }) return d;
        return d.With(x => { x.Names[source] = name; x.Evidence.RemoveAll(e => e.StartsWith("Name von:")); x.Evidence.Add($"Name aus früherem Scan: {source.Label()}"); });
    }

    public void Rename(Device d, string name) { if (Known(d) is { } k) k.CustomName = string.IsNullOrWhiteSpace(name) ? null : name.Trim(); }
    public void SetNote(Device d, string text) { if (Known(d) is { } k) k.Note = string.IsNullOrWhiteSpace(text) ? null : text; }

    public sealed record Missing(string Network, string Key, string Name, IPv4 Ip, string? Mac, string? Vendor, string? Note, DateTime LastSeen);

    /// Früher gesehene Geräte im gescannten Bereich, die in diesem Ergebnis fehlen.
    public List<Missing> MissingFrom(IReadOnlyCollection<Device> devices, IntervalSet addresses)
    {
        var present = devices.Select(Id).ToHashSet();
        return [.. devices.Select(d => d.Network).Where(n => n.Length > 0).Distinct().SelectMany(network => (Networks.GetValueOrDefault(network)?.Devices ?? [])
            .Where(p => !present.Contains(network + "|" + p.Key) && addresses.Contains(p.Value.LastIp.Raw)).Select(p =>
            {
                var mac = p.Key.Contains(':') ? p.Key : null; var vendor = mac is null || Vendors.IsRandom(mac) ? null : Vendors.Name(mac);
                return new Missing(network, p.Key, p.Value.CustomName ?? p.Value.FoundName ?? (vendor is null ? Device.UnknownKind : $"{vendor}-Gerät"), p.Value.LastIp, mac, vendor, p.Value.Note, p.Value.LastSeen);
            }))];
    }
    public void Forget(Missing m) => Networks.GetValueOrDefault(m.Network)?.Devices.Remove(m.Key);
    public void Clear() { Networks.Clear(); sessionNew.Clear(); comparedWith.Clear(); }
}
