using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.UI.Dispatching;
using Windows.ApplicationModel.DataTransfer;

namespace NetworkScanner;

public enum Page { All, New, Missing, PlugIn, Foreign, Category, Settings }
public enum SettingsTab { Ports, Sites, History, Updates }

/// Saved setting for a network behind a subnet router.
public sealed record SiteEntry(string Target, bool Enabled);
public sealed record AppOptions(bool PlugInFindsForeign = false, bool Listens = false, string ExtraForeignRange = "", bool Updates = true);
public sealed record ServiceCount(string Name, string Ports, int Count);

/// Result of a range. Kept until the app quits so that you can switch back without a new scan.
public sealed class StoredScan
{
    public required string Range; public required IntervalSet Addresses; public required HashSet<string> Adapters; public required Dictionary<IPv4, Device> Devices;
    public required IntervalSet Ports; public required string Summary; public DateTime? Baseline; public required DateTime Date;
    public bool IsComplete = true;
    public HashSet<IPv4> Selection = [];
    public HashSet<string> Networks => [.. Devices.Values.Select(d => d.Network)];
    /// Same range in the same network. 192.168.1.0/24 in two places are two entries.
    public bool Covers(IntervalSet a, HashSet<string> networks) => Addresses.Equals(a) && (networks.Count == 0 || Networks.Count == 0 || Networks.Overlaps(networks));
}

/// State of the app. Changes happen only on the UI thread, `Changed` combines them.
public sealed class AppModel
{
    readonly DispatcherQueue ui = DispatcherQueue.GetForCurrentThread();
    bool isQueued;
    public event Action? Changed;
    /// Title and text of a message.
    public event Action<string, string>? Message;
    /// The user has to confirm a large scan.
    public event Action<string>? ConfirmLargeScan;

    public void Notify()
    {
        if (isQueued) return;
        isQueued = true;
        ui.TryEnqueue(() => { isQueued = false; Changed?.Invoke(); });
    }
    public void Post(Action work) => ui.TryEnqueue(() => work());
    public void Fail(string text, string? title = null) => Message?.Invoke(title ?? L("Check Your Input"), text);

    // Input
    public List<NetworkAdapter> Adapters { get; private set; } = [];
    public HashSet<string> SelectedAdapters { get; private set; } = [];
    public string RangeText = "", ExtraPortsText = "", Query = "";
    public Page Page { get; private set; } = Page.All;
    public Category Category { get; private set; }
    public Updater Updater { get; }
    public WatchModel PlugIn { get; }
    public WatchModel Foreign { get; }
    public WatchModel? Watch => Page == Page.PlugIn ? PlugIn : Page == Page.Foreign ? Foreign : null;
    /// Devices with a foreign address from this session. The Newly Connected mode does not report them as new.
    public readonly HashSet<string> ForeignMacs = [];
    public readonly List<string> Filters = [];
    public bool MatchAll;
    public HashSet<IPv4> Selection = [];
    public int SortColumn = 1; public bool SortDescending;
    public List<PortEntry> PortEntries { get; private set; }
    public SettingsTab SettingsTab = SettingsTab.Ports;
    public AppOptions Options { get; private set; }
    /// The key is the network, e.g. "192.168.50.0/24".
    readonly Dictionary<string, SiteEntry> sites;

    // Result
    public Dictionary<IPv4, Device> Devices { get; private set; } = [];
    public bool IsScanning { get; private set; }
    public bool HasScanned { get; private set; }
    public double Progress { get; private set; }
    public string Phase { get; private set; } = "";
    public IntervalSet ScannedPorts { get; private set; } = new();
    public string Summary { get; private set; } = "";
    public DateTime? Baseline { get; private set; }
    public ScanHistory History { get; }
    public List<StoredScan> Scans { get; } = [];
    public StoredScan? Shown { get; private set; }
    public string ShownRange { get; private set; } = "";
    /// Short feedback in the status bar.
    public string? Notice { get; private set; }

    CancellationTokenSource? cancel;
    readonly Dictionary<string, (CancellationTokenSource Cancel, double Progress)> sweeps = [];
    readonly DispatcherQueueTimer noteTimer, noticeTimer;
    string suggested = "";

    public AppModel()
    {
        PortEntries = Load<List<PortEntry>>("ports.json") ?? PortEntry.Defaults;
        History = Load<ScanHistory>("history.json") ?? new();
        sites = Load<Dictionary<string, SiteEntry>>("sites.json") ?? [];
        Options = Load<AppOptions>("options.json") ?? new();
        PlugIn = new(WatchMode.PlugIn, this); Foreign = new(WatchMode.Foreign, this);
        // Do not write to disk after every character while a note is being typed.
        noteTimer = ui.CreateTimer(); noteTimer.Interval = TimeSpan.FromMilliseconds(400); noteTimer.IsRepeating = false; noteTimer.Tick += (_, _) => Save(History, "history.json");
        noticeTimer = ui.CreateTimer(); noticeTimer.Interval = TimeSpan.FromSeconds(8); noticeTimer.IsRepeating = false; noticeTimer.Tick += (_, _) => { Notice = null; Notify(); };
        Updater = new(this); if (Options.Updates) _ = Updater.Check();
        _ = RefreshAdapters();
    }

    public void Go(Page page, Category category = default)
    {
        if (Page == page && Category == category) return;
        Page = page; Category = category;
        // Both modes run only while their page is open.
        if (page != Page.PlugIn) PlugIn.Stop();
        if (page != Page.Foreign) Foreign.Stop();
        Notify();
    }

    // MARK: Adapters and range

    public async Task RefreshAdapters()
    {
        if (IsScanning) return;
        var fresh = await Task.Run(SystemNetwork.Adapters);
        if (IsScanning || fresh.SequenceEqual(Adapters)) return;
        var wasEdited = RangeEdited;
        Adapters = fresh;
        SelectedAdapters.RemoveWhere(id => !fresh.Any(a => a.Id == id));
        if (SelectedAdapters.Count == 0 && fresh.Count > 0) SelectedAdapters.Add(fresh[0].Id);
        ApplySuggestion(wasEdited);
        Notify();
    }

    void ApplySuggestion(bool keepText = false)
    {
        suggested = string.Join(", ", Adapters.Where(a => SelectedAdapters.Contains(a.Id)).Select(a => a.Network).Distinct());
        if (!keepText) RangeText = suggested;
    }
    public bool RangeEdited => suggested.Length > 0 && RangeText != suggested;
    public void ResetRange() { RangeText = suggested; ShowStoredSuggestion(); Notify(); }

    public void SetAdapter(NetworkAdapter a, bool on)
    {
        if (on) SelectedAdapters.Add(a.Id); else if (SelectedAdapters.Count > 1) SelectedAdapters.Remove(a.Id);
        ApplySuggestion(); ShowStoredSuggestion(); Notify();
    }
    public string AdapterLabel => Adapters.Where(a => SelectedAdapters.Contains(a.Id)).Select(a => a.Name).ToList() switch { [] => L("No Network"), [var one] => one, [var first, .. var more] => $"{first} + {more.Count}" };

    // MARK: Sites

    public List<NetworkAdapter> SiteAdapters => [.. Adapters.Where(a => !a.IsLocal).DistinctBy(a => a.Network).OrderBy(a => a.Note, Natural)];
    /// Without an entry, the router's name in the tailnet is suggested. That does not enable the site.
    public SiteEntry Site(NetworkAdapter a) => sites.GetValueOrDefault(a.Network.ToString()) ?? new(a.RouterName ?? "", false);
    public void SetSite(NetworkAdapter a, SiteEntry entry) { sites[a.Network.ToString()] = entry; Save(sites, "sites.json"); }
    public bool HasSite(Device d) => SiteAdapters.Any(a => a.Network.Contains(d.Ip) && Site(a).Enabled);

    // MARK: Earlier results

    /// Shows an earlier result without scanning again.
    public void Show(StoredScan scan)
    {
        if (IsScanning || scan == Shown) return;
        KeepSelection();
        var available = scan.Adapters.Where(id => Adapters.Any(a => a.Id == id)).ToHashSet();
        if (available.Count > 0) { SelectedAdapters = available; ApplySuggestion(keepText: true); }
        RangeText = scan.Range; Devices = scan.Devices; ScannedPorts = scan.Ports; Summary = scan.Summary; Baseline = scan.Baseline;
        Selection = scan.Selection; Shown = scan; ShownRange = scan.Range; HasScanned = true;
        Notify();
    }
    public void Rescan(StoredScan scan) { Show(scan); RangeText = scan.Range; StartScan(); }
    public void Remove(StoredScan scan)
    {
        Scans.Remove(scan);
        if (Shown == scan && !IsScanning) { Shown = null; if (Scans.Count > 0) Show(Scans[^1]); else { Devices = []; Selection = []; HasScanned = false; } }
        Notify();
    }
    void ShowStoredSuggestion()
    {
        try { var a = InputParser.Addresses(RangeText); if (Scans.Where(s => s.Addresses.Equals(a)).MaxBy(s => s.Date) is { } scan) Show(scan); } catch (InputError) { }
    }
    void KeepSelection() { if (Shown is { } s) s.Selection = Selection; }

    // MARK: Scan

    public void ToggleScan() { if (IsScanning) StopScan(); else StartScan(); }

    sealed class Batch { public readonly Dictionary<IPv4, Device> Devices = []; public ScanEvent.Progress? Progress; public readonly List<string> Failures = []; }

    public async void StartScan(bool confirmed = false)
    {
        if (IsScanning) return;
        IntervalSet addresses, extra;
        try { addresses = InputParser.Addresses(RangeText); extra = InputParser.Ports(ExtraPortsText); }
        catch (InputError e) { Fail(e.Message); return; }
        if (!confirmed && (addresses.Count > 4096 || extra.Count > 2000)) { ConfirmLargeScan?.Invoke(L($"{addresses.Count:N0} addresses and {extra.Count:N0} additional ports can take several minutes.")); return; }
        // Selected adapters take precedence, the others help with ranges entered by hand.
        var config = new ScanConfiguration(addresses, [.. Adapters.OrderBy(a => SelectedAdapters.Contains(a.Id) ? 0 : 1)], [.. PortEntries.Select(p => p.Copy())])
            { ExtraPorts = extra, Sites = [.. SiteAdapters.Where(a => Site(a).Enabled).Select(a => new RemoteSite(a.Network, Site(a).Target))] };

        PlugIn.Stop(); Foreign.Stop();
        if (Page is Page.PlugIn or Page.Foreign or Page.Settings) Page = Page.All;
        KeepSelection();
        var kept = Selection; var started = DateTime.Now; var adapters = SelectedAdapters.ToHashSet();
        using var stop = cancel = new CancellationTokenSource();
        Shown = null; ShownRange = RangeText.Trim(); IsScanning = true; HasScanned = true; Progress = 0; Phase = L("Looking for devices"); Devices = []; Selection = []; ScannedPorts = config.AllPorts;
        Notify();

        // Collect events so that the interface redraws only a few times per second.
        var gate = new Lock(); var batch = new Batch(); List<string> failures = [];
        void Take()
        {
            Batch b; lock (gate) { b = batch; batch = new(); }
            foreach (var (ip, d) in b.Devices) Devices[ip] = d;
            if (b.Progress is { } p && !stop.IsCancellationRequested) { Progress = Math.Max(Progress, p.Value); Phase = p.Text; }
            failures.AddRange(b.Failures);
            Notify();
        }
        var timer = ui.CreateTimer(); timer.Interval = TimeSpan.FromMilliseconds(200); timer.Tick += (_, _) => Take(); timer.Start();
        List<Device> result;
        try
        {
            result = await Task.Run(() => new ScanEngine(config, stop.Token, e =>
            {
                lock (gate) switch (e) { case ScanEvent.Found f: batch.Devices[f.Device.Ip] = f.Device; break; case ScanEvent.Progress p: batch.Progress = p; break; case ScanEvent.SiteFailed s: batch.Failures.Add(s.Text); break; }
            }).Run());
        }
        catch (Exception e) { App.Log(e); Fail(e.Message, L("Scan Failed")); stop.Cancel(); result = [.. Devices.Values]; }
        timer.Stop(); Take();
        Finish(result, config, failures, stop.IsCancellationRequested, started, kept, adapters);
        cancel = null;
    }

    public void StopScan() { cancel?.Cancel(); Phase = L("Stopping"); Notify(); }

    void Finish(List<Device> result, ScanConfiguration config, List<string> failures, bool cancelled, DateTime started, HashSet<IPv4> kept, HashSet<string> adapters)
    {
        IsScanning = false;
        History.Record(result, config.Addresses, !cancelled);
        var devices = result.ToDictionary(d => d.Ip, History.Completed);
        var index = Scans.FindIndex(s => s.Covers(config.Addresses, [.. result.Select(d => d.Network)]));
        if (index >= 0)
        {
            var earlier = Scans[index].Devices.Values.GroupBy(d => d.Key).ToDictionary(g => g.Key, g => g.First());
            devices = devices.ToDictionary(p => p.Key, p => earlier.TryGetValue(p.Value.Key, out var old) ? p.Value.KeepingPorts(old, config.AllPorts) : p.Value);
        }
        Devices = devices;
        if (Selection.Count == 0) Selection = [.. kept.Where(Devices.ContainsKey)];
        Baseline = result.Select(d => History.Baseline(d.Network)).Max();
        Save(History, "history.json");
        var count = config.Addresses.Count == 1 ? L("1 address") : L($"{config.Addresses.Count:N0} addresses");
        Summary = cancelled ? L($"Scan stopped at {started:t}") : L($"{count} scanned at {started:t} in {Math.Round((DateTime.Now - started).TotalSeconds)} seconds");
        if (failures.Count > 0) Summary += L(". Router not queried, ") + string.Join(' ', failures);
        // A cancelled scan does not overwrite a complete result.
        if (index < 0 || !cancelled)
        {
            var scan = new StoredScan { Range = ShownRange, Addresses = config.Addresses, Adapters = adapters, Devices = Devices, Ports = config.AllPorts, Summary = Summary, Baseline = Baseline, Date = started, IsComplete = !cancelled, Selection = Selection };
            if (index >= 0) Scans[index] = scan; else Scans.Add(scan);
            Shown = scan;
        }
        Notify();
    }

    /// Adds an individually examined device to the history and to matching results.
    public Device Absorb(Device found, IntervalSet addresses)
    {
        History.Record([found], addresses, false);
        var d = History.Completed(found);
        Save(History, "history.json");
        foreach (var scan in Scans.Where(s => s.Addresses.Contains(d.Ip.Raw) && s.Networks.Contains(d.Network)))
        {
            // A device with a new address should not appear twice in the list.
            foreach (var ip in scan.Devices.Where(p => p.Value.Key == d.Key && p.Key != d.Ip).Select(p => p.Key).ToList()) scan.Devices.Remove(ip);
            scan.Devices[d.Ip] = d;
        }
        Notify();
        return d;
    }

    // MARK: Display

    public static readonly StringComparer Natural = StringComparer.Create(CultureInfo.CurrentCulture, CompareOptions.NumericOrdering | CompareOptions.IgnoreCase);

    public string Name(Device d) => History.Known(d)?.CustomName ?? History.Completed(d).Name;
    bool Matches(Page page, Category c, Device d) => page switch { Page.All => true, Page.New => History.IsNew(d), Page.Category => d.Categories.Contains(c), _ => false };
    public int Count(Page page, Category c = default) => page == Page.Missing ? Missing.Count : Devices.Values.Count(d => Matches(page, c, d));

    /// "port:502" in the search field is read as a port filter.
    (string Text, string? Port) ParsedQuery
    {
        get
        {
            var m = Regex.Match(Query, @"port:\s*(\d*)", RegexOptions.IgnoreCase);
            return !m.Success ? (Query.Trim(), null) : (Query.Remove(m.Index, m.Length).Trim(), m.Groups[1].Length > 0 ? m.Groups[1].Value : null);
        }
    }
    public List<string> ActiveFilters => ParsedQuery.Port is { } p ? [.. Filters, p] : [.. Filters];

    public sealed record Item(Device Device, string Name, bool IsNew, string Services, string? Note)
    {
        public string Vendor => Device.Vendor ?? (Device.IsRandomMac ? L("Private address") : "");
    }

    public List<Item> Visible()
    {
        var (text, port) = ParsedQuery; var active = ActiveFilters;
        var items = Devices.Values.Where(d =>
        {
            if (!Matches(Page, Category, d)) return false;
            if (Filters.Count > 0 && !(MatchAll ? Filters.All(d.Speaks) : Filters.Any(d.Speaks))) return false;
            if (port is not null && !d.Speaks(port)) return false;
            return text.Length == 0 || new[] { Name(d), d.Ip.ToString(), d.Mac, d.Vendor, d.Kind, d.Model, History.Known(d)?.Note }.Any(t => t?.Contains(text, StringComparison.CurrentCultureIgnoreCase) == true);
        }).Select(d =>
        {
            var hits = d.Ports.Where(p => active.Any(f => f == p.Service || f == p.Number.ToString())).ToList();
            var services = hits.Count == 0 ? string.Join(", ", d.Ports.Select(p => p.Service).Distinct()) : string.Join(", ", hits.Select(p => p.Service.StartsWith("Port ") ? p.Service : $"{p.Service} · {p.Number}"));
            return new Item(d, Name(d), History.IsNew(d), services, History.Known(d)?.Note);
        });
        IOrderedEnumerable<Item> By<T>(Func<Item, T> key, IComparer<T>? c = null) => SortDescending ? items.OrderByDescending(key, c) : items.OrderBy(key, c);
        return [.. (SortColumn switch { 0 => By(i => i.Name, Natural), 2 => By(i => i.Vendor, Natural), 3 => By(i => i.Device.Mac ?? ""), 4 => By(i => i.Services, Natural), _ => By(i => i.Device.Ip) }).ThenBy(i => i.Device.Ip)];
    }

    public Device? SelectedDevice => Selection.Count == 1 ? Devices.GetValueOrDefault(Selection.First()) : null;

    public List<ServiceCount> Services => [.. Devices.Values.SelectMany(d => d.Ports.GroupBy(p => p.Service)).GroupBy(g => g.Key)
        .Select(g => new ServiceCount(g.Key, g.Key.StartsWith("Port ") ? "" : string.Join(", ", g.SelectMany(p => p).Select(p => p.Number).Distinct().Order()), g.Count())).OrderByDescending(s => s.Count).ThenBy(s => s.Name, Natural)];

    public void ToggleFilter(string f) { if (!Filters.Remove(f)) Filters.Add(f); Notify(); }
    public void ClearFilters() { Filters.Clear(); Notify(); }
    /// Filtered ports that the last scan did not check at all.
    public List<string> UnscannedPorts => [.. ActiveFilters.Where(f => ushort.TryParse(f, out var n) && n > 0 && !ScannedPorts.Contains(n))];
    public void ScanMissingPorts()
    {
        IntervalSet? given = null; try { given = InputParser.Ports(ExtraPortsText); } catch (InputError) { }
        ExtraPortsText = string.Join(", ", UnscannedPorts.Where(p => given?.Contains(uint.Parse(p)) != true).Prepend(ExtraPortsText.Trim()).Where(t => t.Length > 0));
        StartScan();
    }

    // MARK: Actions

    public void Copy(string text, string? notice = null)
    {
        var data = new DataPackage(); data.SetText(text);
        try { Clipboard.SetContent(data); Clipboard.Flush(); Show(notice ?? L($"{(text.Contains('\n') ? L($"{text.Split('\n').Length} entries") : text)} copied")); }
        catch (System.Runtime.InteropServices.COMException) { Fail(L("Another app is using the clipboard. Try again."), L("Copying Failed")); }
    }

    public void Open(Device d, OpenPort? port = null)
    {
        if ((port ?? d.PrimaryPort) is not { } p) return;
        ProcessStartInfo Shell(string file, string arguments = "") => new(file, arguments) { UseShellExecute = true };
        string At(int standard) => p.Number == standard ? "" : $":{p.Number}";
        var system = Environment.SystemDirectory;
        var info = p.OpenWith switch
        {
            OpenWith.Http => Shell($"http://{d.Ip}{At(80)}"), OpenWith.Https => Shell($"https://{d.Ip}{At(443)}"),
            OpenWith.Ssh => Shell(Path.Combine(system, "cmd.exe"), $"/k ssh {(p.Number == 22 ? "" : $"-p {p.Number} ")}{d.Ip}"),
            OpenWith.Smb => Shell(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), $@"\\{d.Ip}"),
            OpenWith.Rdp => Shell(Path.Combine(system, "mstsc.exe"), $"/v:{d.Ip}{At(3389)}"),
            OpenWith.Vnc => Shell($"vnc://{d.Ip}{At(5900)}"), _ => null
        };
        if (info is null) return;
        try { Process.Start(info)?.Dispose(); }
        catch (System.ComponentModel.Win32Exception) { Fail(p.OpenWith == OpenWith.Vnc ? L($"Windows has no program for VNC. Install a VNC viewer or connect to {d.Ip} there.") : L("Windows finds no suitable program."), L("Opening Failed")); }
    }

    public void Rename(Device d, string name) { History.Rename(d, name); Save(History, "history.json"); Notify(); }
    public void ClearHistory() { History.Clear(); Baseline = null; Save(History, "history.json"); Notify(); }
    public void SetNote(Device d, string text) { History.SetNote(d, text); noteTimer.Start(); Notify(); }
    public void SaveNotes() { if (noteTimer.IsRunning) { noteTimer.Stop(); Save(History, "history.json"); } }
    public void SetPorts(List<PortEntry> entries) { PortEntries = entries; SavePorts(); }
    public void SavePorts() => Save(PortEntries, "ports.json");
    public void SetOptions(AppOptions o) { if (o != Options) { Options = o; Save(o, "options.json"); } }
    public void Show(string notice) { Notice = notice; noticeTimer.Stop(); noticeTimer.Start(); Notify(); }

    // MARK: Missing devices and Wake-on-LAN

    public List<ScanHistory.Missing> Missing => IsScanning || Shown is not { IsComplete: true } s ? [] : History.MissingFrom([.. Devices.Values], s.Addresses);
    public void Forget(IEnumerable<ScanHistory.Missing> items) { foreach (var m in items) History.Forget(m); Save(History, "history.json"); Notify(); }
    public bool CanWake(string? mac, IPv4 ip) => mac is not null && WakeOnLan.AdapterFor(ip, Adapters) is not null;

    public async void Wake(IEnumerable<(string Name, string? Mac, IPv4 Ip)> targets)
    {
        var adapters = Adapters; var valid = targets.Where(t => CanWake(t.Mac, t.Ip)).ToList();
        if (valid.Count == 0) { Fail(WakeFailure.NotLocal, L("Cannot Wake Up")); return; }
        try
        {
            await Task.Run(() => { foreach (var t in valid) WakeOnLan.Wake(t.Mac!, t.Ip, adapters); });
            Show(valid.Count == 1 ? L($"Wake-up packet sent to {valid[0].Name}. Starting up can take a minute.") : L($"Wake-up packets sent to {valid.Count} devices. Starting up can take a minute."));
        }
        catch (WakeFailure e) { Fail(e.Message, L("Wake-Up Failed")); }
    }

    // MARK: Check all ports

    static string SweepKey(Device d) => d.Network + "|" + d.Ip;
    public double? SweepProgress(Device d) => sweeps.TryGetValue(SweepKey(d), out var s) ? s.Progress : null;
    public void CancelSweep(Device d) { if (sweeps.TryGetValue(SweepKey(d), out var s)) s.Cancel.Cancel(); }

    public async void Sweep(Device d)
    {
        var key = SweepKey(d);
        if (IsScanning || sweeps.ContainsKey(key)) return;
        using var stop = new CancellationTokenSource(); var before = d.Ports.Select(p => p.Number).ToHashSet();
        sweeps[key] = (stop, 0); Notify();
        List<OpenPort>? ports = null; var sweep = new PortSweep(d, Adapters, [.. PortEntries.Select(p => p.Copy())]);
        try { ports = await Task.Run(() => sweep.Run(stop.Token, v => Post(() => { if (sweeps.ContainsKey(key)) { sweeps[key] = (stop, v); Notify(); } }))); }
        catch (Exception e) { App.Log(e); Fail(e.Message, L("Port Check Failed")); }
        sweeps.Remove(key); Notify();
        if (ports is null) return;
        Device Apply(Device x) => SweepKey(x) != key ? x : x.With(y => { y.Ports = ports; y.FullPortScan = DateTime.Now; });
        foreach (var list in Scans.Select(s => s.Devices).Append(Devices).Distinct()) if (list.TryGetValue(d.Ip, out var x)) list[d.Ip] = Apply(x);
        foreach (var w in new[] { PlugIn, Foreign }) if (w.DeviceFor(d.Mac) is { } x) w.Update(Apply(x));
        var added = ports.Count(p => !before.Contains(p.Number));
        Show($"{Name(d)}: {(added == 0 ? L("no other open ports") : added == 1 ? L("1 more open port") : L($"{added} more open ports"))}");
    }

    // MARK: Export

    public string ExportName => Path.GetFileNameWithoutExtension(L($"Network Scan {ShownRange.Replace('/', '-')} {DateTime.Now:yyyy-MM-dd}.csv"));
    public void Export(string path, List<Item> items)
    {
        static string Date(DateTime? d) => d?.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) ?? "";
        List<string[]> rows = [[L("IP Address"), "Name", L("Device Type"), L("Model"), "Firmware", L("Vendor"), L("MAC Address"), L("Open Ports"), L("New"), L("Note"), L("First Seen"), L("Last Seen")]];
        rows.AddRange(items.Select(i =>
        {
            var d = i.Device; var known = History.Known(d);
            return new[] { d.Ip.ToString(), i.Name, d.Kind, d.Model ?? "", d.Firmware ?? "", d.Vendor ?? "", d.Mac ?? "", string.Join(", ", d.Ports.Select(p => p.Service.StartsWith("Port ") ? $"{p.Number}" : $"{p.Number} {p.Service}")), i.IsNew ? L("yes") : L("no"), i.Note ?? "", Date(known?.FirstSeen), Date(known?.LastSeen) };
        }));
        // Excel expects a semicolon where the comma is the decimal separator.
        try { File.WriteAllBytes(path, Csv.Make(rows, CultureInfo.CurrentCulture.TextInfo.ListSeparator is [var c] ? c : ';')); Show(L($"{items.Count} devices exported to {Path.GetFileName(path)}")); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Fail(e.Message, L("Export Failed")); }
    }

    // MARK: Saving

    /// The folder keeps its German name in every language, so that the history is found again.
    public static string Folder { get { var f = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Netzwerkscanner"); Directory.CreateDirectory(f); return f; } }

    static T? Load<T>(string name) where T : class
    {
        var path = Path.Combine(Folder, name);
        if (!File.Exists(path)) return null;
        try { return JsonSerializer.Deserialize<T>(File.ReadAllBytes(path)); }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException or NotSupportedException)
        {
            // Set an unreadable file aside instead of overwriting it on the next save.
            App.Log(e); try { File.Copy(path, path + ".broken", true); } catch (IOException) { }
            return null;
        }
    }

    void Save<T>(T value, string name)
    {
        try
        {
            // Write completely first, then replace. The old file survives a crash that way.
            var path = Path.Combine(Folder, name); var temp = path + ".new";
            File.WriteAllBytes(temp, JsonSerializer.SerializeToUtf8Bytes(value)); File.Move(temp, path, true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Fail(e.Message, L("Saving Failed")); }
    }
}
