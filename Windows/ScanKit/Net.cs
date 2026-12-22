using System.Net;
using System.Net.Sockets;

namespace ScanKit;

static class Net
{
    static readonly bool OnWindows = OperatingSystem.IsWindows();

    /// Legt den Adapter fest, sonst entscheidet bei mehreren Netzen die Routingtabelle.
    static void Bind(Socket s, int? nic)
    {
        if (!OnWindows || nic is not { } index || index <= 0) return;
        try { s.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31 /* IP_UNICAST_IF */, IPAddress.HostToNetworkOrder(index)); } catch (SocketException) { }
    }

    public static Socket Udp(int? nic)
    {
        var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        // Sonst wirft Windows beim Empfang einen Fehler, sobald ein Gerät „Port geschlossen“ meldet.
        if (OnWindows) try { s.IOControl(unchecked((int)0x9800000C), [0], null); } catch (SocketException) { }
        Bind(s, nic);
        return s;
    }

    public static Socket Tcp(int? nic)
    {
        var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { LingerState = new LingerOption(true, 0) };
        // Windows wiederholt abgelehnte Verbindungen sonst zwei Sekunden lang. SIO_TCP_INITIAL_RTO: Standardzeit, keine Wiederholung.
        if (OnWindows) try { s.IOControl(unchecked((int)0x98000011), [0xFF, 0xFF, 0xFE, 0], null); } catch (SocketException) { }
        Bind(s, nic);
        return s;
    }

    public static async Task<byte[]?> Query(IPv4 ip, int port, int? nic, byte[] bytes, double timeout)
    {
        using var s = Udp(nic);
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(timeout));
        try
        {
            await s.SendToAsync(bytes, new IPEndPoint(ip.Address, port));
            var buffer = new byte[9216];
            while (true)
            {
                var r = await s.ReceiveFromAsync(buffer, new IPEndPoint(IPAddress.Any, 0), limit.Token);
                if (IPv4.From(((IPEndPoint)r.RemoteEndPoint).Address) == ip) return buffer[..r.ReceivedBytes];
            }
        }
        catch (Exception e) when (e is SocketException or OperationCanceledException) { return null; }
    }
}

/// Kurze TCP-Unterhaltung für Banner und Modbus.
sealed class TcpSession : IDisposable
{
    readonly Socket socket;
    TcpSession(Socket s) => socket = s;
    public void Dispose() => socket.Dispose();

    public static async Task<TcpSession?> Open(IPv4 ip, int port, int? nic, double timeout)
    {
        var s = Net.Tcp(nic);
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(timeout));
        try { await s.ConnectAsync(new IPEndPoint(ip.Address, port), limit.Token); return new(s); }
        catch (Exception e) when (e is SocketException or OperationCanceledException) { s.Dispose(); return null; }
    }

    public async Task<byte[]> Exchange(byte[] bytes, double timeout, Func<List<byte>, bool> done)
    {
        List<byte> data = [];
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(timeout));
        try
        {
            if (bytes.Length > 0) await socket.SendAsync(bytes, limit.Token);
            var buffer = new byte[2048];
            while (!done(data) && data.Count < 8192)
            {
                var n = await socket.ReceiveAsync(buffer, limit.Token);
                if (n == 0) break;
                data.AddRange(buffer.AsSpan(0, n));
            }
        }
        catch (Exception e) when (e is SocketException or OperationCanceledException) { }
        return [.. data];
    }
}

readonly record struct Probe(IPv4 Ip, int Port, int? Nic);
enum ProbeResult { Open, Refused, Silent, Unreachable }

static class TcpScanner
{
    /// Viele Verbindungsversuche parallel. Jede Verbindung wird sofort wieder geschlossen. `result` läuft nie gleichzeitig.
    public static async Task Run(int count, Func<int, Probe> probe, int parallel, double timeout, CancellationToken cancel, Action<int>? progress, Action<Probe, ProbeResult, double> result)
    {
        // Der Verbindungsaufruf blockiert unter Windows je nach Netzwerkfilter einige Millisekunden.
        ThreadPool.GetMinThreads(out var workers, out var io); if (workers < 64) ThreadPool.SetMinThreads(64, io);
        int next = -1, finished = 0; var gate = new Lock(); var limit = TimeSpan.FromSeconds(timeout);
        // Windows wiederholt hier keine verlorenen Pakete (siehe Net.Tcp). Das übernimmt eine zweite Runde, aber nur bei Geräten, die sonst meist antworten.
        List<Probe> silent = []; Dictionary<IPv4, int> answers = [];
        async Task Worker()
        {
            while (!cancel.IsCancellationRequested)
            {
                var i = Interlocked.Increment(ref next);
                if (i >= count) return;
                var p = probe(i);
                var start = System.Diagnostics.Stopwatch.GetTimestamp();
                var outcome = await Attempt(p, limit);
                var time = System.Diagnostics.Stopwatch.GetElapsedTime(start).TotalSeconds;
                lock (gate)
                {
                    finished++; result(p, outcome, time); progress?.Invoke(finished);
                    if (outcome == ProbeResult.Silent) silent.Add(p); else if (outcome != ProbeResult.Unreachable) answers[p.Ip] = answers.GetValueOrDefault(p.Ip) + 1;
                }
            }
        }
        await Task.WhenAll(Enumerable.Range(0, Math.Min(parallel, count)).Select(_ => Task.Run(Worker)));
        if (cancel.IsCancellationRequested) return;
        var again = silent.GroupBy(p => p.Ip).Where(g => answers.GetValueOrDefault(g.Key) > g.Count()).SelectMany(g => g).ToList();
        await Parallel.ForEachAsync(again, new ParallelOptions { MaxDegreeOfParallelism = Math.Min(parallel, 64) }, async (p, _) =>
        {
            if (cancel.IsCancellationRequested) return;
            var start = System.Diagnostics.Stopwatch.GetTimestamp();
            var outcome = await Attempt(p, limit);
            lock (gate) if (outcome != ProbeResult.Silent) result(p, outcome, System.Diagnostics.Stopwatch.GetElapsedTime(start).TotalSeconds);
        });
    }

    static async Task<ProbeResult> Attempt(Probe p, TimeSpan limit)
    {
        // Ereignisse statt Ausnahmen: Bei Zehntausenden abgelehnten Verbindungen wären Ausnahmen zu teuer.
        using var args = new SocketAsyncEventArgs { RemoteEndPoint = new IPEndPoint(p.Ip.Address, p.Port) };
        var done = new TaskCompletionSource<SocketError>(TaskCreationOptions.RunContinuationsAsynchronously);
        args.Completed += (_, e) => done.TrySetResult(e.SocketError);
        Socket s;
        try { s = Net.Tcp(p.Nic); } catch (SocketException) { return ProbeResult.Unreachable; }
        using (s)
        {
            try { if (!s.ConnectAsync(args)) done.TrySetResult(args.SocketError); } catch (SocketException e) { done.TrySetResult(e.SocketErrorCode); }
            if (await Task.WhenAny(done.Task, Task.Delay(limit)) != done.Task) { s.Dispose(); await done.Task; return ProbeResult.Silent; }
        }
        return done.Task.Result switch
        {
            SocketError.Success => ProbeResult.Open,
            SocketError.ConnectionRefused or SocketError.ConnectionReset => ProbeResult.Refused,
            SocketError.TimedOut => ProbeResult.Silent,
            _ => ProbeResult.Unreachable
        };
    }
}
