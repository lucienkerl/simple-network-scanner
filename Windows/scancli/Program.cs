using System.Diagnostics;
using ScanKit;
using static ScanKit.Localization;

// Test tool: scancli [range] [extra ports] [-v] | --adapters | --plugin | --foreign [--admin] | --ports <IP>
Console.OutputEncoding = System.Text.Encoding.UTF8; Language = "en";
if (args is [PacketListener.Argument, var pipe]) return PacketListener.Serve(pipe);
if (args is ["--arp", ..])
{
    // Compares how many devices ARP finds at different speeds.
    var nic = SystemNetwork.Adapters().First(a => a.IsLocal); var ips = Enumerable.Range(1, 510).Select(n => (new IPv4(0x0A000000u + (uint)n), nic.Index)).ToList();
    var all = new HashSet<IPv4>(); var log = new List<(string, HashSet<IPv4>)>();
    foreach (var (name, rate, rounds) in new[] { ("250/s", 250, 1), ("125/s", 125, 1), ("80/s", 80, 1), ("250/s twice", 250, 2), ("125/s twice", 125, 2) })
    {
        var hits = new HashSet<IPv4>(); var watch = System.Diagnostics.Stopwatch.StartNew(); var first1 = 0;
        for (var r = 0; r < rounds; r++) { SystemNetwork.ResolveAll([.. ips.Where(x => !hits.Contains(x.Item1))], 512, rate, default, (ip, _) => { lock (hits) hits.Add(ip); }); if (r == 0) first1 = hits.Count; }
        all.UnionWith(hits); log.Add(($"{name}: {watch.Elapsed.TotalSeconds:0.0} s, first {first1}", hits));
    }
    foreach (var (name, hits) in log) Console.WriteLine($"{name}, {hits.Count} of {all.Count}, missing: {string.Join(" ", all.Except(hits).Order())}");
    return 0;
}
var clock = Stopwatch.StartNew(); string T() => $"{clock.Elapsed.TotalSeconds,5:0.0}s";
var adapters = SystemNetwork.Adapters();
foreach (var a in adapters) Console.WriteLine($"{(a.IsPrimary ? "*" : " ")} {NetworkAdapter.GroupLabel(a.Group)} | {a.Name} | {a.Network} | {a.Note} | Router {a.Router?.ToString() ?? "-"}{(a.IsWireless ? " | Wi-Fi" : "")}");
Console.WriteLine($"{T()} adapters read");
if (args.Contains("--adapters") || adapters.Count == 0) return 0;
var first = adapters[0]; var words = args.Where(a => !a.StartsWith('-')).ToArray();
if (args.Contains("--plugin") || args.Contains("--foreign"))
{
    using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(words.Length > 0 ? int.Parse(words[0]) : 50));
    var listener = args.Contains("--admin") ? await PacketListener.Start(Environment.ProcessPath!) : null;
    var foreign = args.Contains("--foreign");
    await new Watcher(foreign ? WatchMode.Foreign : WatchMode.PlugIn, [first], foreign || args.Contains("--with-foreign"), listener, new(), [], stop.Token, e =>
    {
        switch (e)
        {
            case WatchEvent.Changed c: Console.WriteLine($"{T()} list:"); foreach (var i in c.Items) Console.WriteLine($"        {i.Ip} {i.Mac} {i.Vendor} {i.Reason}{(i.IsForeign ? " foreign" : "")}{(i.LocalIp is { } l ? $" also {l}" : "")}{(i.HasAnnounced ? " announced" : "")}"); break;
            case WatchEvent.Ready r: Console.WriteLine($"{T()} ready, {r.Known} known"); break;
            case WatchEvent.Probing { Value: null }: Console.WriteLine($"{T()} first pass finished"); break;
            case WatchEvent.Failed f: Console.WriteLine($"{T()} ERROR {f.Text}"); break;
        }
    }).Run();
    return 0;
}
var range = InputParser.Addresses(args.Contains("--ports") || words.Length == 0 ? args.Contains("--ports") ? words[0] : first.Network.ToString() : words[0]);
var phase = "";
var devices = await new ScanEngine(new(range, adapters, PortEntry.Defaults) { ExtraPorts = !args.Contains("--ports") && words.Length > 1 ? InputParser.Ports(words[1]) : new() }, default, e =>
{
    if (e is ScanEvent.Progress p && p.Text != phase) { phase = p.Text; Console.WriteLine($"{T()} {phase}"); }
    if (e is ScanEvent.SiteFailed s) Console.WriteLine("Router: " + s.Text);
}).Run();
foreach (var d in devices)
{
    Console.WriteLine($"{d.Ip} | {d.Name} | {d.Vendor ?? "-"} | {d.Mac ?? "-"} | {d.Kind} | {string.Join('+', d.Categories.Select(c => c.Label()))} | {string.Join(", ", d.Ports.Select(p => $"{p.Number} {p.Service}"))}");
    if (args.Contains("-v")) Console.WriteLine("      " + string.Join("; ", d.Evidence));
}
Console.WriteLine($"{T()} {devices.Count} devices, named: {devices.Count(d => d.Names.Count > 0)}, with MAC: {devices.Count(d => d.Mac is not null)}, Ping: {devices.Count(d => d.AnsweredPing)}, open ports: {devices.Sum(d => d.Ports.Count)}");
if (args.Contains("--ports") && devices.Count > 0)
{
    var ports = await new PortSweep(devices[0], adapters, PortEntry.Defaults).Run(default, _ => { });
    foreach (var p in ports!) Console.WriteLine($"  {p.Number} {p.Service} [{p.OpenWith}] {p.Detail}");
    Console.WriteLine($"{T()} all ports checked: {ports.Count} open");
}
return 0;
