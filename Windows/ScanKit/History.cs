using System.Text.Json.Serialization;

namespace ScanKit;

public sealed class KnownDevice
{
    public DateTime FirstSeen { get; set; }
    public DateTime LastSeen { get; set; }
    public IPv4 LastIp { get; set; }
    public string? CustomName { get; set; }
    public string? Note { get; set; }
    /// Name last found on the network. Helps when a device does not answer Bonjour or DNS during a scan.
    public string? FoundName { get; set; }
    public NameSource? FoundSource { get; set; }
}

public sealed class NetworkHistory
{
    public DateTime? LastScan { get; set; }
    /// Addresses already scanned completely. Only there can a device be "new".
    public IntervalSet Covered { get; set; } = new();
    public Dictionary<string, KnownDevice> Devices { get; set; } = [];
}

/// History per network. "New" means: never seen before in a range that was already scanned.
/// Devices once detected as new stay new until the app quits.
public sealed class ScanHistory
{
    [JsonInclude] public Dictionary<string, NetworkHistory> Networks { get; private set; } = [];
    readonly HashSet<string> sessionNew = [];
    readonly Dictionary<string, DateTime> comparedWith = [];

    static string Id(Device d) => d.Network + "|" + d.Key;
    public bool IsNew(Device d) => sessionNew.Contains(Id(d));
    public KnownDevice? Known(Device d) => Networks.GetValueOrDefault(d.Network)?.Devices.GetValueOrDefault(d.Key);
    /// Looks up a MAC address in all networks, most recently seen first.
    public KnownDevice? Known(string mac) => Networks.Values.Select(n => n.Devices.GetValueOrDefault(mac)).Where(k => k is not null).MaxBy(k => k!.LastSeen);
    /// Time of the scan used for comparison in this session.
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
                // Local devices without a MAC (e.g. after a cancelled scan) cannot be recognized again and must not count as new.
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

    /// Adds a previously found name if this scan yielded only a web page title or no name at all.
    public Device Completed(Device d)
    {
        if (d.Mac is null && !d.IsRouted || d.Names.Keys.Any(k => k < NameSource.Modbus) || Known(d) is not { FoundName: { } name, FoundSource: { } source }) return d;
        return d.With(x => { x.Names[source] = name; x.Evidence.RemoveAll(e => Enum.GetValues<NameSource>().Any(s => e == L($"Name from: {s.Label()}"))); x.Evidence.Add(L($"Name from earlier scan: {source.Label()}")); });
    }

    public void Rename(Device d, string name) { if (Known(d) is { } k) k.CustomName = string.IsNullOrWhiteSpace(name) ? null : name.Trim(); }
    public void SetNote(Device d, string text) { if (Known(d) is { } k) k.Note = string.IsNullOrWhiteSpace(text) ? null : text; }

    public sealed record Missing(string Network, string Key, string Name, IPv4 Ip, string? Mac, string? Vendor, string? Note, DateTime LastSeen);

    /// Devices seen before in the scanned range that are missing from this result.
    public List<Missing> MissingFrom(IReadOnlyCollection<Device> devices, IntervalSet addresses)
    {
        var present = devices.Select(Id).ToHashSet();
        return [.. devices.Select(d => d.Network).Where(n => n.Length > 0).Distinct().SelectMany(network => (Networks.GetValueOrDefault(network)?.Devices ?? [])
            .Where(p => !present.Contains(network + "|" + p.Key) && addresses.Contains(p.Value.LastIp.Raw)).Select(p =>
            {
                var mac = p.Key.Contains(':') ? p.Key : null; var vendor = mac is null || Vendors.IsRandom(mac) ? null : Vendors.Name(mac);
                return new Missing(network, p.Key, p.Value.CustomName ?? p.Value.FoundName ?? (vendor is null ? Device.UnknownKind : L($"{vendor} device")), p.Value.LastIp, mac, vendor, p.Value.Note, p.Value.LastSeen);
            }))];
    }
    public void Forget(Missing m) => Networks.GetValueOrDefault(m.Network)?.Devices.Remove(m.Key);
    public void Clear() { Networks.Clear(); sessionNew.Clear(); comparedWith.Clear(); }
}
