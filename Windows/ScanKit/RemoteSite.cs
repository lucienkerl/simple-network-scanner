using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;

namespace ScanKit;

/// A network behind a subnet router that may be queried over SSH.
public sealed record RemoteSite(Cidr Network, string Target)
{
    /// "name", "user@name", optionally with ":port". Nothing that ssh could read as an option.
    public static bool IsValid(string target) => Regex.IsMatch(target, @"\A([A-Za-z0-9_][A-Za-z0-9_.\-]*@)?[A-Za-z0-9_][A-Za-z0-9_.\-]*(:[0-9]{1,5})?\z");
}

public sealed class RemoteFailure(string message) : Exception(message)
{
    internal static RemoteFailure Explain(string stderr, string target)
    {
        var t = stderr.ToLowerInvariant();
        bool Has(params string[] words) => words.Any(t.Contains);
        return new(Has("host key verification failed", "host key is known") ? L($"The router’s key is not confirmed yet or has changed. Connect once in Terminal with “ssh {target}”.")
            : Has("permission denied", "too many authentication") ? L("Sign-in was rejected. Check the user and SSH key, the app cannot enter a password.")
            : Has("could not resolve") ? L($"The name “{target}” is unknown.")
            : Has("refused") ? L("The router does not accept SSH connections.")
            : Has("additional check") ? L($"Tailscale SSH requires confirmation in the browser. Connect once in Terminal with “ssh {target}”.")
            : Has("timed out") || t.Trim().Length == 0 ? L("The router does not respond over SSH.")
            : L($"SSH reports: {stderr.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)[^1]}"));
    }
}

/// An SSH session on the subnet router. Nothing is installed or stored there:
/// The router pings its network, reads its neighbor table and relays Bonjour queries.
public sealed class RemoteRouter : IDisposable
{
    internal sealed record Neighbor(IPv4 Ip, string Mac, bool IsReachable);
    internal abstract record Line
    {
        public sealed record Address(IPv4 Ip, int Prefix, string? Mac) : Line;
        public sealed record Host(string Name) : Line;
        public sealed record Near(Neighbor Neighbor) : Line;
        public sealed record Datagram(int Channel, IPv4 From, string Data) : Line;
        public sealed record Mark(char Kind) : Line; // E = search finished, P = Bonjour ready, X = no Python, I = no "ip"
    }

    readonly Process process;
    readonly object gate = new();
    readonly StringBuilder errors = new();
    readonly Dictionary<int, List<(byte[], IPv4)>> datagrams = new() { [0] = [], [1] = [] };
    readonly List<Line.Address> addresses = [];
    readonly List<Neighbor> neighbors = [];
    bool ended, sweepDone, hasIp = true;
    /// null as long as the router has not reported anything about it.
    bool? relay;
    readonly RemoteSite site;
    internal string? HostName { get; private set; }

    // Do not use single quotes, the program itself is inside single quotes.
    static readonly string Python = new StreamReader(typeof(RemoteRouter).Assembly.GetManifestResourceStream("relay.py")!).ReadToEnd().ReplaceLineEndings("\n");

    /// Empty `ranges` = only check the connection.
    internal static string Script(Cidr network, IReadOnlyList<Interval> ranges)
    {
        var loops = string.Join("\n", ranges.Select(r => $"""
              i={r.Low}; while [ $i -le {r.High} ]; do
                ping -c 1 -W 1 $((i/16777216)).$((i/65536%256)).$((i/256%256)).$((i%256)) >/dev/null 2>&1 &
                n=$((n+1)); [ $((n%64)) -eq 0 ] && wait
                i=$((i+1))
              done
            """));
        var sweep = ranges.Count == 0 ? "" : $"""
            ( n=0
            {loops}
              wait; sleep 6
              ip -4 neigh show | while read -r a d e l m s; do [ "$l" = lladdr ] && echo "N $a $m $s"; done
              echo E ) </dev/null &
            """;
        return $$"""
            LC_ALL=C; export LC_ALL; PATH=$PATH:/usr/sbin:/sbin; export PATH
            command -v ip >/dev/null || { echo I; exit 0; }
            echo "H $(hostname)"
            own=$(ip -4 -o addr show | while read -r n d f a r; do echo "${a%/*}"; done)
            ip -4 -o addr show | while read -r n d f a r; do echo "A $a $(cat /sys/class/net/$d/address 2>/dev/null)"; done
            {{sweep}}
            if command -v python3 >/dev/null; then python3 -u -c "$PROGRAM" {{network}} $own; else echo X; fi
            wait
            """.ReplaceLineEndings("\n");
    }

    internal static string Command(Cidr network, IReadOnlyList<Interval> ranges)
    {
        static string Quoted(string s) => "'" + s.Replace("'", @"'\''") + "'";
        return $"env PROGRAM={Quoted(Python)} sh -c {Quoted(Script(network, ranges))}";
    }

    internal static Line? Parse(string line)
    {
        var p = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        static string? Mac(string t) => Regex.IsMatch(t, @"\A([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\z") && t != "00:00:00:00:00:00" ? t.ToUpperInvariant() : null;
        switch (p)
        {
            case ["A", var a, .. var more]:
                var parts = a.Split('/');
                return IPv4.Parse(parts[0]) is { } ip ? new Line.Address(ip, parts.Length > 1 && int.TryParse(parts[1], out var n) ? n : 32, more.Length > 0 ? Mac(more[0]) : null) : null;
            case ["H", var name]: return new Line.Host(name);
            case ["N", var a, var m, .., var state]: return IPv4.Parse(a) is { } near && Mac(m) is { } mac ? new Line.Near(new(near, mac, state == "REACHABLE")) : null;
            case ["E" or "P" or "X" or "I"]: return new Line.Mark(p[0][0]);
            case ["D", "0" or "1", var from, var data]: return IPv4.Parse(from) is { } f && System.Buffers.Text.Base64.IsValid(data) ? new Line.Datagram(p[1][0] - '0', f, data) : null;
            default: return null;
        }
    }

    /// `options` only for tests, otherwise the user's SSH configuration applies.
    internal RemoteRouter(RemoteSite site, IReadOnlyList<Interval> ranges, string[]? options = null)
    {
        this.site = site;
        if (!RemoteSite.IsValid(site.Target)) throw new RemoteFailure(L($"“{site.Target}” is not a valid SSH target. Example: root@router"));
        var parts = site.Target.Split(':');
        var own = Path.Combine(Environment.SystemDirectory, "OpenSSH", "ssh.exe");
        var info = new ProcessStartInfo(File.Exists(own) ? own : "ssh")
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = new UTF8Encoding(false), StandardErrorEncoding = new UTF8Encoding(false), StandardInputEncoding = new UTF8Encoding(false)
        };
        // BatchMode: no prompts. ssh then rejects unknown host keys, and it should stay that way.
        string[] arguments = ["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2", "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes",
            "-o", "RemoteCommand=none", "-o", "PermitLocalCommand=no", "-o", "LogLevel=ERROR", .. options ?? [], .. parts.Length > 1 ? new[] { "-p", parts[1] } : [], "--", parts[0], Command(site.Network, ranges)];
        foreach (var a in arguments) info.ArgumentList.Add(a);
        try { process = Process.Start(info)!; }
        catch (Win32Exception) { throw new RemoteFailure(L("SSH is missing on this PC. Install “OpenSSH Client” in Windows Settings under “Optional features”.")); }
        process.OutputDataReceived += (_, e) => Receive(e.Data);
        process.ErrorDataReceived += (_, e) => { lock (gate) if (e.Data is not null && errors.Length < 8192) errors.AppendLine(e.Data); };
        process.BeginOutputReadLine(); process.BeginErrorReadLine();
    }

    public void Dispose()
    {
        try { process.StandardInput.Close(); } catch (IOException) { }
        try { if (!process.HasExited) process.Kill(); } catch (InvalidOperationException) { }
        lock (gate) { ended = true; Monitor.PulseAll(gate); }
        process.Dispose();
    }

    void Receive(string? text)
    {
        lock (gate)
        {
            if (text is null) ended = true;
            else switch (Parse(text))
            {
                case Line.Address a: addresses.Add(a); break;
                case Line.Host h: HostName = h.Name; break;
                case Line.Near n: neighbors.Add(n.Neighbor); break;
                case Line.Datagram d: datagrams[d.Channel].Add((Convert.FromBase64String(d.Data), d.From)); break;
                case Line.Mark { Kind: 'E' }: sweepDone = true; break;
                case Line.Mark { Kind: 'P' }: relay = true; break;
                case Line.Mark { Kind: 'X' }: relay = false; break;
                case Line.Mark { Kind: 'I' }: hasIp = false; ended = true; break;
            }
            Monitor.PulseAll(gate);
        }
    }

    /// Call only inside `lock (gate)`.
    void Wait(double seconds, CancellationToken cancel, Func<bool> done)
    {
        var clock = Stopwatch.StartNew();
        while (!done() && !ended && !cancel.IsCancellationRequested && clock.Elapsed.TotalSeconds < seconds) Monitor.Wait(gate, 100);
    }

    /// Waits for the sign-in and checks whether the router itself is in the network. Returns whether Bonjour is possible.
    internal bool Connect(CancellationToken cancel)
    {
        lock (gate)
        {
            Wait(12, cancel, () => relay is not null);
            cancel.ThrowIfCancellationRequested();
            // Error text and end arrive through separate pipes.
            if (ended && addresses.Count == 0) Monitor.Wait(gate, 300);
            if (!hasIp) throw new RemoteFailure(L("The “ip” command is missing on the router. Linux routers are supported."));
            if (addresses.Count == 0) throw RemoteFailure.Explain(errors.ToString(), site.Target);
            if (!addresses.Any(a => a.Prefix < 32 && new Cidr(a.Ip, a.Prefix).Contains(site.Network.Base) || site.Network.Contains(a.Ip))) throw new RemoteFailure(L($"The router itself is not in the network {site.Network}."));
            return relay ?? false;
        }
    }

    /// MAC addresses as seen by the router, null on cancellation or connection loss.
    internal List<Neighbor>? NeighborTable(CancellationToken cancel, double timeout)
    {
        lock (gate)
        {
            Wait(timeout, cancel, () => sweepDone);
            return !sweepDone ? null : [.. neighbors.Where(n => site.Network.Contains(n.Ip)), .. addresses.Where(a => a.Mac is not null && site.Network.Contains(a.Ip)).Select(a => new Neighbor(a.Ip, a.Mac!, true))];
        }
    }
    internal List<IPv4> OwnAddresses { get { lock (gate) return [.. addresses.Select(a => a.Ip).Where(site.Network.Contains)]; } }

    /// Channels 0 and 1 are separate sockets so that Bonjour and UPnP do not mix.
    internal IMulticastLink Link(int channel) => new Channel(this, channel);
    sealed class Channel(RemoteRouter router, int channel) : IMulticastLink
    {
        public void Send(byte[] bytes, IPv4 group, int port)
        {
            try { lock (router.process) { router.process.StandardInput.Write($"{channel} {group} {port} {Convert.ToBase64String(bytes)}\n"); router.process.StandardInput.Flush(); } }
            catch (Exception e) when (e is IOException or ObjectDisposedException or InvalidOperationException) { }
        }
        public List<(byte[], IPv4)> Receive(double timeout)
        {
            lock (router.gate)
            {
                var clock = Stopwatch.StartNew(); var wait = TimeSpan.FromSeconds(timeout);
                while (router.datagrams[channel].Count == 0 && clock.Elapsed < wait) if (!Monitor.Wait(router.gate, wait - clock.Elapsed is var rest && rest > TimeSpan.Zero ? rest : TimeSpan.Zero)) break;
                var result = router.datagrams[channel]; router.datagrams[channel] = [];
                return result;
            }
        }
    }

    /// For the settings: only sign in and look, without querying the network.
    public static string Check(RemoteSite site)
    {
        using var router = new RemoteRouter(site, []);
        return router.Connect(CancellationToken.None) ? L("Connected. MAC addresses and Bonjour names are available.") : L("Connected. MAC addresses are available, but Bonjour names require Python 3 on the router.");
    }
}
