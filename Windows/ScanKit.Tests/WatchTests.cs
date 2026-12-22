namespace ScanKit.Tests;

public class WatchTests
{
    const string A = "24:6F:28:00:00:01", B = "24:6F:28:00:00:02", Router = "24:6F:28:00:00:FF";
    static IPv4 Ip(string t) => IPv4.Of(t);
    static WatchState State(WatchMode mode = WatchMode.PlugIn, params string[] seen) => new(mode, [new Cidr(Ip("10.0.0.0"), 24)], [Router], seen);
    static Dictionary<string, IPv4> Answers(params (string, string)[] a) => a.ToDictionary(x => x.Item1, x => Ip(x.Item2));

    [Fact] public void ReportsOnlyNewDevices()
    {
        var s = State(); s.Observe(new(A, Ip("10.0.0.5"))); s.EndRound(Answers((A, "10.0.0.5"))); s.Ready();
        s.Observe(new(A, Ip("10.0.0.5"))); s.Observe(new(Router, Ip("192.168.1.1"))); Assert.Empty(s.Items);
        s.Observe(new(B, Ip("10.0.0.9"))); Assert.Equal((Ip("10.0.0.9"), WatchReason.New, false), (s.Items[B].Ip!.Value, s.Items[B].Reason, s.Items[B].IsForeign)); Assert.Single(s.Items);
        s.Observe(new(A, Ip("10.0.0.6"))); Assert.Equal(WatchReason.Moved, s.Items[A].Reason);
    }
    [Fact] public void ReturningDevices()
    {
        static WatchState Known() { var s = State(); s.Observe(new(A, Ip("10.0.0.5"))); s.EndRound(Answers((A, "10.0.0.5"))); s.Ready(); return s; }
        var s = Known(); for (var i = 0; i < 2; i++) s.EndRound(Answers()); s.EndRound(Answers((A, "10.0.0.5"))); Assert.Empty(s.Items); // kurze Aussetzer zählen nicht
        for (var i = 0; i < 5; i++) s.EndRound(Answers()); s.EndRound(Answers((A, "10.0.0.5"))); Assert.Equal(WatchReason.Returned, s.Items[A].Reason);
        var quick = Known(); quick.Observe(new(A, IsJoining: true)); Assert.Empty(quick.Items); // nur WLAN erneuert
        quick.EndRound(Answers()); quick.Observe(new(A, IsJoining: true)); Assert.Equal((WatchReason.Returned, Ip("10.0.0.5")), (quick.Items[A].Reason, quick.Items[A].Ip!.Value));
    }
    [Fact] public void AddressArrivesLater()
    {
        var s = State(); s.Ready(); s.Observe(new(A)); Assert.Empty(s.Items); // unauffälliger Verkehr ohne Adresse
        s.Observe(new(A, HostName: "esp-1", IsJoining: true)); Assert.Null(s.Items[A].Ip);
        s.Observe(new(A, Ip("169.254.3.4"))); Assert.True(s.Items[A].IsLinkLocal && s.Items[A].IsForeign);
        s.Observe(new(A, Ip("10.0.0.7"))); s.Observe(new(A, Ip("192.168.1.7"))); Assert.Equal((Ip("10.0.0.7"), false, "esp-1"), (s.Items[A].Ip!.Value, s.Items[A].IsForeign, s.Items[A].HostName));
    }
    [Fact] public void SecondAddressAndSilentDevices()
    {
        var s = State(WatchMode.Foreign); s.Observe(new(A, Ip("10.0.0.5"))); s.Observe(new(A, Ip("10.10.10.97"))); s.Observe(new(B, Ip("10.10.10.98")));
        Assert.Equal(Ip("10.0.0.5"), s.Items[A].LocalIp); Assert.Equal(Ip("10.10.10.97"), s.Items[A].Ip); Assert.Null(s.Items[B].LocalIp); s.Observe(new(B, Ip("10.0.0.6"))); Assert.Equal(Ip("10.0.0.6"), s.Items[B].LocalIp);
        var p = State(); p.Observe(new(A, Ip("10.0.0.5"))); p.Observe(new(B, Ip("10.0.0.6"))); p.EndRound(Answers((A, "10.0.0.5"))); Assert.Equal([Ip("10.0.0.6")], p.Silent);
        p.EndRound(Answers((B, "10.0.0.6"))); p.Ready(); p.EndRound(Answers((B, "10.0.0.6"))); Assert.Empty(p.Silent); Assert.Empty(p.Items);
    }
    [Fact] public void EarlierForeignDevices()
    {
        var s = State(WatchMode.PlugIn, A); s.Ready(); s.Observe(new(A, Ip("169.254.7.217"))); s.Observe(new(B, Ip("192.168.1.10"))); Assert.False(s.Items.ContainsKey(A)); Assert.False(s.Items[B].HasAnnounced);
        s.Observe(new(A, Ip("169.254.7.217"), IsAnnouncing: true)); s.Observe(new(B, Ip("192.168.1.10"), IsAnnouncing: true)); Assert.Equal(WatchReason.Returned, s.Items[A].Reason); Assert.True(s.Items[B].HasAnnounced); Assert.Equal(WatchReason.New, s.Items[B].Reason);
    }
    [Fact] public void ForeignMode()
    {
        var s = State(WatchMode.Foreign); s.Observe(new(A, Ip("10.0.0.5"))); s.Observe(new(B, Ip("192.168.1.10"))); Assert.Equal([B], s.Items.Keys); Assert.True(s.Items[B].IsForeign);
        for (var i = 1; i <= 20; i++) s.Observe(new(A, Ip($"192.168.2.{i}"))); Assert.Equal([B], s.Items.Keys); // Proxy-ARP
    }
    [Fact] public void PacketLines()
    {
        const string head = "\t24-6F-28-00-00-01 > FF-FF-FF-FF-FF-FF, ethertype ARP (0x0806), length 60: ";
        Assert.Equal(new Frame(A, Ip("10.0.0.243")), PacketListener.Parse(head + "Request who-has 10.0.1.18 tell 10.0.0.243, length 46"));
        Assert.Equal(new Frame(A, Ip("192.168.1.10"), IsAnnouncing: true), PacketListener.Parse(head + "Request who-has 192.168.1.10 tell 192.168.1.10, length 46"));
        Assert.Equal(new Frame(A, Ip("192.168.1.10"), IsAnnouncing: true), PacketListener.Parse(head + "Announcement 192.168.1.10, length 46"));
        Assert.Equal(new Frame(A, IsJoining: true), PacketListener.Parse(head + "Request who-has 192.168.1.10 tell 0.0.0.0, length 46")); Assert.Equal(new Frame(A, IsJoining: true), PacketListener.Parse(head + "Probe 192.168.1.10, length 46"));
        Assert.Equal(new Frame(A, Ip("192.168.1.10")), PacketListener.Parse(head + "Reply 192.168.1.10 is-at 24-6F-28-00-00-01, length 46"));
        const string dhcp = "\t24-6F-28-00-00-01 > FF-FF-FF-FF-FF-FF, ethertype IPv4 (0x0800), length 342: ";
        Assert.Equal(new Frame(A, IsJoining: true), PacketListener.Parse(dhcp + "0.0.0.0.68 > 255.255.255.255.67: BOOTP/DHCP, Request from 24-6f-28-00-00-01, length 300")); Assert.Null(PacketListener.Parse(dhcp + "10.0.0.5.68 > 10.0.0.1.67: BOOTP/DHCP, Request"));
        foreach (var other in new[] { "", "Verarbeitung erfolgt...", "20:54:32.659346900 PktGroupId 1, PktNumber 1, Typ Ethernet" }) Assert.Null(PacketListener.Parse(other));
    }
    [Fact] public void Temporary()
    {
        var t = new TemporaryAddress(Ip("192.168.1.10"), "Ethernet 2", new HashSet<IPv4> { Ip("192.168.1.239") });
        Assert.EndsWith("add address \"Ethernet 2\" 192.168.1.238 255.255.255.0 store=active skipassource=true", t.Add); Assert.Equal("netsh interface ipv4 delete address \"Ethernet 2\" 192.168.1.238 store=active", t.Remove);
    }
}

public class RemoteTests
{
    static readonly Cidr Net = new(IPv4.Of("10.9.0.0"), 24);
    [Fact] public void Targets()
    {
        foreach (var good in new[] { "router", "root@router", "pi@100.65.1.2", "root@router.example.ts.net:2222" }) Assert.True(RemoteSite.IsValid(good), good);
        foreach (var bad in new[] { "", "-oProxyCommand=x", "root@-x", "a b", "a;b", "$(x)", "router:", "a@b@c", "a'b", "router\n" }) Assert.False(RemoteSite.IsValid(bad), bad);
    }
    [Fact] public void Lines()
    {
        Assert.Equal(new RemoteRouter.Line.Address(IPv4.Of("10.9.0.1"), 24, "02:42:AC:11:00:02"), RemoteRouter.Parse("A 10.9.0.1/24 02:42:ac:11:00:02"));
        Assert.Equal(new RemoteRouter.Line.Near(new(IPv4.Of("10.9.0.5"), "24:6F:28:00:00:01", true)), RemoteRouter.Parse("N 10.9.0.5 24:6f:28:00:00:01 REACHABLE"));
        Assert.Equal(new RemoteRouter.Line.Near(new(IPv4.Of("10.9.0.5"), "24:6F:28:00:00:01", false)), RemoteRouter.Parse("N 10.9.0.5 24:6f:28:00:00:01 STALE"));
        Assert.Equal(new RemoteRouter.Line.Datagram(1, IPv4.Of("10.9.0.5"), "AQI="), RemoteRouter.Parse("D 1 10.9.0.5 AQI="));
        foreach (var bad in new[] { "", "N", "N x y z", "D 1 2 3", "D 7 10.9.0.5 AQI=", "Willkommen auf dem Server", "A kaputt" }) Assert.Null(RemoteRouter.Parse(bad));
    }
    [Fact] public void Failures()
    {
        Assert.Contains("Schlüssel des Routers", RemoteFailure.Explain("Host key verification failed.\r\n", "r").Message); Assert.Contains("abgelehnt", RemoteFailure.Explain("root@r: Permission denied (publickey).", "r").Message); Assert.Contains("antwortet nicht", RemoteFailure.Explain("", "r").Message);
    }
    [Fact] public void ShellSyntax()
    {
        Assert.DoesNotContain("'", new StreamReader(typeof(RemoteRouter).Assembly.GetManifestResourceStream("relay.py")!).ReadToEnd());
        if (OperatingSystem.IsWindows()) return; // dort fehlt /bin/sh
        foreach (var ranges in new List<Interval>[] { [], [new(IPv4.Of("10.9.0.1").Raw, IPv4.Of("10.9.0.20").Raw)] })
        {
            using var p = System.Diagnostics.Process.Start("/bin/sh", ["-n", "-c", RemoteRouter.Command(Net, ranges)]); p.WaitForExit(); Assert.Equal(0, p.ExitCode);
            Assert.DoesNotContain("\r", RemoteRouter.Command(Net, ranges));
        }
    }

    [Fact]
    public void ErkenntEigenePktmonFilter()
    {
        const string head = "Paketfilter:\n     # Name                EtherType Protokoll Port \n     - ----                --------- --------- ---- \n";
        const string own = "     1 NetzwerkscannerARP  ARP                      \n     2 NetzwerkscannerDHCP IPv4      UDP         67 \n";
        Assert.True(PacketListener.OnlyOwn(head + own));
        Assert.False(PacketListener.OnlyOwn(head + own + "     3 MeinFilter          IPv4      TCP         80 \n"));
        Assert.False(PacketListener.OnlyOwn("Paketfilter:\n    Keine\n"));
    }
}
