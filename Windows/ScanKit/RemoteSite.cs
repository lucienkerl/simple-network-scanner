using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;

namespace ScanKit;

/// Ein Netz hinter einem Subnet-Router, der per SSH gefragt werden darf.
public sealed record RemoteSite(Cidr Network, string Target)
{
    /// „name“, „benutzer@name“, wahlweise mit „:port“. Nichts, was ssh als Option lesen könnte.
    public static bool IsValid(string target) => Regex.IsMatch(target, @"\A([A-Za-z0-9_][A-Za-z0-9_.\-]*@)?[A-Za-z0-9_][A-Za-z0-9_.\-]*(:[0-9]{1,5})?\z");
}

public sealed class RemoteFailure(string message) : Exception(message)
{
    internal static RemoteFailure Explain(string stderr, string target)
    {
        var t = stderr.ToLowerInvariant();
        bool Has(params string[] words) => words.Any(t.Contains);
        return new(Has("host key verification failed", "host key is known") ? $"Der Schlüssel des Routers ist noch nicht bestätigt oder hat sich geändert. Verbinde dich einmal im Terminal mit „ssh {target}“."
            : Has("permission denied", "too many authentication") ? "Die Anmeldung wurde abgelehnt. Prüfe Benutzer und SSH-Schlüssel, ein Passwort kann die App nicht eingeben."
            : Has("could not resolve") ? $"Der Name „{target}“ ist nicht bekannt."
            : Has("refused") ? "Der Router nimmt keine SSH-Verbindung an."
            : Has("additional check") ? $"Tailscale SSH verlangt eine Bestätigung im Browser. Verbinde dich einmal im Terminal mit „ssh {target}“."
            : Has("timed out") || t.Trim().Length == 0 ? "Der Router antwortet nicht per SSH."
            : $"SSH meldet: {stderr.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)[^1]}");
    }
}

/// Eine SSH-Sitzung auf dem Subnet-Router. Dort wird nichts installiert oder gespeichert:
/// Der Router pingt sein Netz, liest seine Nachbartabelle und reicht Bonjour-Anfragen weiter.
public sealed class RemoteRouter : IDisposable
{
    internal sealed record Neighbor(IPv4 Ip, string Mac, bool IsReachable);
    internal abstract record Line
    {
        public sealed record Address(IPv4 Ip, int Prefix, string? Mac) : Line;
        public sealed record Host(string Name) : Line;
        public sealed record Near(Neighbor Neighbor) : Line;
        public sealed record Datagram(int Channel, IPv4 From, string Data) : Line;
        public sealed record Mark(char Kind) : Line; // E = Suche fertig, P = Bonjour bereit, X = kein Python, I = kein „ip“
    }

    readonly Process process;
    readonly object gate = new();
    readonly StringBuilder errors = new();
    readonly Dictionary<int, List<(byte[], IPv4)>> datagrams = new() { [0] = [], [1] = [] };
    readonly List<Line.Address> addresses = [];
    readonly List<Neighbor> neighbors = [];
    bool ended, sweepDone, hasIp = true;
    /// null, solange der Router noch nichts dazu gemeldet hat.
    bool? relay;
    readonly RemoteSite site;
    internal string? HostName { get; private set; }

    // Kein einfaches Anführungszeichen verwenden, das Programm steht selbst in einfachen.
    static readonly string Python = new StreamReader(typeof(RemoteRouter).Assembly.GetManifestResourceStream("relay.py")!).ReadToEnd().ReplaceLineEndings("\n");

    /// `ranges` leer = nur die Verbindung prüfen.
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

    /// `options` nur für Tests, sonst gilt die SSH-Konfiguration des Benutzers.
    internal RemoteRouter(RemoteSite site, IReadOnlyList<Interval> ranges, string[]? options = null)
    {
        this.site = site;
        if (!RemoteSite.IsValid(site.Target)) throw new RemoteFailure($"„{site.Target}“ ist kein gültiges SSH-Ziel. Beispiel: root@router");
        var parts = site.Target.Split(':');
        var own = Path.Combine(Environment.SystemDirectory, "OpenSSH", "ssh.exe");
        var info = new ProcessStartInfo(File.Exists(own) ? own : "ssh")
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = new UTF8Encoding(false), StandardErrorEncoding = new UTF8Encoding(false), StandardInputEncoding = new UTF8Encoding(false)
        };
        // BatchMode: keine Rückfragen. Unbekannte Host-Schlüssel lehnt ssh dann ab, das soll so bleiben.
        string[] arguments = ["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2", "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes",
            "-o", "RemoteCommand=none", "-o", "PermitLocalCommand=no", "-o", "LogLevel=ERROR", .. options ?? [], .. parts.Length > 1 ? new[] { "-p", parts[1] } : [], "--", parts[0], Command(site.Network, ranges)];
        foreach (var a in arguments) info.ArgumentList.Add(a);
        try { process = Process.Start(info)!; }
        catch (Win32Exception) { throw new RemoteFailure("SSH fehlt auf diesem PC. Installiere „OpenSSH-Client“ in den Windows-Einstellungen unter „Optionale Features“."); }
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

    /// Nur innerhalb von `lock (gate)` aufrufen.
    void Wait(double seconds, CancellationToken cancel, Func<bool> done)
    {
        var clock = Stopwatch.StartNew();
        while (!done() && !ended && !cancel.IsCancellationRequested && clock.Elapsed.TotalSeconds < seconds) Monitor.Wait(gate, 100);
    }

    /// Wartet auf die Anmeldung und prüft, ob der Router selbst in dem Netz steht. Gibt zurück, ob Bonjour möglich ist.
    internal bool Connect(CancellationToken cancel)
    {
        lock (gate)
        {
            Wait(12, cancel, () => relay is not null);
            cancel.ThrowIfCancellationRequested();
            // Fehlertext und Ende kommen über getrennte Leitungen.
            if (ended && addresses.Count == 0) Monitor.Wait(gate, 300);
            if (!hasIp) throw new RemoteFailure("Auf dem Router fehlt der Befehl „ip“. Unterstützt werden Linux-Router.");
            if (addresses.Count == 0) throw RemoteFailure.Explain(errors.ToString(), site.Target);
            if (!addresses.Any(a => a.Prefix < 32 && new Cidr(a.Ip, a.Prefix).Contains(site.Network.Base) || site.Network.Contains(a.Ip))) throw new RemoteFailure($"Der Router steht selbst nicht im Netz {site.Network}.");
            return relay ?? false;
        }
    }

    /// MAC-Adressen aus Sicht des Routers, null bei Abbruch oder Verbindungsverlust.
    internal List<Neighbor>? NeighborTable(CancellationToken cancel, double timeout)
    {
        lock (gate)
        {
            Wait(timeout, cancel, () => sweepDone);
            return !sweepDone ? null : [.. neighbors.Where(n => site.Network.Contains(n.Ip)), .. addresses.Where(a => a.Mac is not null && site.Network.Contains(a.Ip)).Select(a => new Neighbor(a.Ip, a.Mac!, true))];
        }
    }
    internal List<IPv4> OwnAddresses { get { lock (gate) return [.. addresses.Select(a => a.Ip).Where(site.Network.Contains)]; } }

    /// Kanal 0 und 1 sind getrennte Sockets, damit sich Bonjour und UPnP nicht vermischen.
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

    /// Für die Einstellungen: nur anmelden und nachsehen, ohne das Netz abzufragen.
    public static string Check(RemoteSite site)
    {
        using var router = new RemoteRouter(site, []);
        return router.Connect(CancellationToken.None) ? "Verbindung steht. MAC-Adressen und Bonjour-Namen sind verfügbar." : "Verbindung steht. MAC-Adressen sind verfügbar, für Bonjour-Namen fehlt Python 3 auf dem Router.";
    }
}
