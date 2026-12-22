using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Text.RegularExpressions;

namespace ScanKit;

/// Liest ARP- und DHCP-Pakete mit dem Windows-eigenen Paketmonitor (pktmon) mit. Dafür fragt Windows nach Administratorrechten.
/// Nur dieser Hilfsprozess läuft mit erhöhten Rechten. Er endet, sobald die App die Verbindung schließt.
public sealed partial class PacketListener : IDisposable
{
    public sealed class Failure(string message) : Exception(message) { public bool IsCancelled { get; init; } }
    public const string Argument = "--listen";
    static readonly TimeSpan Limit = TimeSpan.FromMinutes(16);

    readonly NamedPipeServerStream pipe;
    readonly StreamReader reader;
    PacketListener(NamedPipeServerStream p) { pipe = p; reader = new(p); }
    public void Dispose() => pipe.Dispose();

    /// Startet den Hilfsprozess. Kehrt zurück, sobald die Sicherheitsabfrage beantwortet ist und pktmon läuft.
    public static async Task<PacketListener> Start(string executable)
    {
        var name = "Netzwerkscanner-" + Guid.NewGuid().ToString("N");
        var pipe = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        try
        {
            using var process = await Task.Run(() => Process.Start(new ProcessStartInfo(executable, $"{Argument} {name}") { UseShellExecute = true, Verb = "runas", WindowStyle = ProcessWindowStyle.Hidden })) ?? throw new Failure("Der Hilfsprozess lässt sich nicht starten.");
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            await pipe.WaitForConnectionAsync(limit.Token);
            var listener = new PacketListener(pipe);
            var answer = await listener.reader.ReadLineAsync(limit.Token);
            return answer == "OK" ? listener : throw new Failure(answer ?? "Der Paketmonitor von Windows lässt sich nicht starten.");
        }
        catch (Win32Exception e) { pipe.Dispose(); throw new Failure("Windows hat das Mitlesen nicht freigegeben.") { IsCancelled = e.NativeErrorCode == 1223 }; }
        catch (OperationCanceledException) { pipe.Dispose(); throw new Failure("Der Paketmonitor von Windows antwortet nicht."); }
        catch { pipe.Dispose(); throw; }
    }

    internal async Task Run(Action<Frame> observe, CancellationToken cancel)
    {
        try
        {
            while (await reader.ReadLineAsync(cancel) is { } line)
                if (line.Split('|') is [var mac, var ip, var joining, var announcing]) observe(new Frame(mac, IPv4.Parse(ip), IsJoining: joining == "1", IsAnnouncing: announcing == "1"));
            if (!cancel.IsCancellationRequested) throw new Failure("Das Mitlesen wurde von Windows beendet.");
        }
        catch (Exception e) when (e is OperationCanceledException or IOException or ObjectDisposedException) { }
        finally { Dispose(); }
    }

    // MARK: Hilfsprozess mit Administratorrechten

    static string Pktmon(string arguments)
    {
        using var p = Process.Start(new ProcessStartInfo(Tool, arguments) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true })!;
        var text = p.StandardOutput.ReadToEnd(); p.WaitForExit();
        return text;
    }
    static string Tool => Path.Combine(Environment.SystemDirectory, "PktMon.exe");

    public static int Serve(string pipeName)
    {
        // Der Name kommt über die Befehlszeile und darf nichts anderes als eine eigene Leitung bezeichnen.
        if (!Regex.IsMatch(pipeName, "^Netzwerkscanner-[0-9a-f]{32}$")) return 2;
        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        try { pipe.Connect(5000); } catch (Exception e) when (e is TimeoutException or IOException) { return 1; }
        using var writer = new StreamWriter(pipe) { AutoFlush = true };
        if (!File.Exists(Tool)) { writer.WriteLine("Diese Windows-Version hat keinen Paketmonitor."); return 1; }
        // Eine laufende Aufzeichnung oder eigene Filter des Benutzers bleiben unangetastet.
        var filters = Pktmon("filter list");
        for (var i = 0; i < 6 && OnlyOwn(filters); i++) { Thread.Sleep(500); filters = Pktmon("filter list"); } // der vorige Hilfsprozess räumt noch auf
        if (OnlyOwn(filters)) { Pktmon("stop"); Pktmon("filter remove"); } // Reste eines abgebrochenen Hilfsprozesses
        else if (FilterRow().IsMatch(filters)) { writer.WriteLine("Der Paketmonitor von Windows wird schon benutzt (pktmon-Filter sind gesetzt)."); return 1; }
        Process? capture = null; var started = false;
        try
        {
            Pktmon("filter add NetzwerkscannerARP -d ARP"); Pktmon("filter add NetzwerkscannerDHCP -d IPv4 -t UDP -p 67");
            capture = Process.Start(new ProcessStartInfo(Tool, "start --capture --comp nics --pkt-size 0 --log-mode real-time") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardInput = true })!;
            // Endet pktmon sofort, läuft schon eine andere Aufzeichnung.
            if (capture.WaitForExit(1500)) { writer.WriteLine("Der Paketmonitor von Windows wird schon benutzt oder lässt sich nicht starten."); return 1; }
            started = true;
            writer.WriteLine("OK");
            var gone = Task.Run(() => { try { pipe.ReadByte(); } catch (Exception e) when (e is IOException or ObjectDisposedException) { } });
            _ = Task.WhenAny(gone, Task.Delay(Limit)).ContinueWith(_ => Pktmon("stop"));
            while (capture.StandardOutput.ReadLine() is { } line)
                if (Parse(line) is { } f) writer.WriteLine($"{f.Mac}|{f.Ip}|{(f.IsJoining ? 1 : 0)}|{(f.IsAnnouncing ? 1 : 0)}");
            return 0;
        }
        catch (IOException) { return 0; } // App beendet
        finally
        {
            if (started) Pktmon("stop");
            Pktmon("filter remove");
            if (capture is { HasExited: false }) capture.Kill();
            capture?.Dispose();
        }
    }

    internal static bool OnlyOwn(string filters) => FilterRow().Matches(filters) is { Count: > 0 } rows && rows.All(r => r.Value.TrimStart().Split(' ', StringSplitOptions.RemoveEmptyEntries)[1].StartsWith("Netzwerkscanner"));

    [GeneratedRegex(@"^\s+\d+\s+\S+", RegexOptions.Multiline)] private static partial Regex FilterRow();
    [GeneratedRegex(@"^\s*(?<mac>(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}) > [0-9A-Fa-f-]{17}, ethertype (?<type>ARP|IPv4)[^:]*: (?<rest>.*)$")] private static partial Regex Packet();
    [GeneratedRegex(@"^Request who-has (?<target>[\d.]+)(?: \([^)]*\))? tell (?<sender>[\d.]+)")] private static partial Regex ArpRequest();
    [GeneratedRegex(@"^Reply (?<sender>[\d.]+) is-at")] private static partial Regex ArpReply();
    [GeneratedRegex(@"^Announcement (?<sender>[\d.]+)")] private static partial Regex ArpAnnouncement();
    [GeneratedRegex(@"^Probe (?<target>[\d.]+)|^Request who-has (?<target>[\d.]+) tell 0\.0\.0\.0")] private static partial Regex ArpProbe();

    /// Wertet eine Zeile der pktmon-Ausgabe aus, sie entspricht dem Format von tcpdump.
    internal static Frame? Parse(string line)
    {
        var m = Packet().Match(line);
        if (!m.Success) return null;
        var mac = m.Groups["mac"].Value.ToUpperInvariant().Replace('-', ':'); var rest = m.Groups["rest"].Value;
        if (m.Groups["type"].Value == "IPv4") return rest.StartsWith("0.0.0.0.68 >") ? new(mac, IsJoining: true) : null;
        if (ArpProbe().IsMatch(rest)) return new(mac, IsJoining: true);
        if (ArpAnnouncement().Match(rest) is { Success: true } a) return new(mac, IPv4.Parse(a.Groups["sender"].Value), IsAnnouncing: true);
        if (ArpRequest().Match(rest) is { Success: true } r) return new(mac, IPv4.Parse(r.Groups["sender"].Value), IsAnnouncing: r.Groups["sender"].Value == r.Groups["target"].Value);
        return ArpReply().Match(rest) is { Success: true } p ? new(mac, IPv4.Parse(p.Groups["sender"].Value)) : null;
    }
}
