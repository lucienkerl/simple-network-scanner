namespace ScanKit.Tests;

public class ReleaseTests
{
    static Release? Make(string tag) => Release.Parse($$"""{"tag_name":"{{tag}}","assets":[{"name":"a.exe","browser_download_url":"https://example.com/a.exe","digest":"sha256:AB12","size":5},{"name":"b.exe","browser_download_url":"https://example.com/b.exe","digest":null,"size":5}]}""");

    [Fact] public void Parse()
    {
        var r = Make("v0.5.0")!;
        Assert.Equal("0.5.0", r.Version); Assert.Equal(new(new("https://example.com/a.exe"), "ab12", 5), Assert.Single(r.Files).Value);
        Assert.Null(Make("nightly")); Assert.Null(Make("v1.-2")); Assert.Null(Release.Parse("{}")); Assert.Null(Release.Parse("<html>")); Assert.Null(Release.Parse("[]"));
    }
    [Fact] public void Order()
    {
        var r = Make("v0.10")!;
        Assert.True(r.IsNewer("0.9.9")); Assert.True(r.IsNewer("0.4"));
        Assert.False(r.IsNewer("0.10.0")); Assert.False(r.IsNewer("0.10.1")); Assert.False(r.IsNewer("1.0")); Assert.False(r.IsNewer("?"));
    }
    [Fact] public async Task Checksum()
    {
        var path = Path.GetTempFileName();
        try { await File.WriteAllTextAsync(path, "abc"); Assert.Equal("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", await Release.Checksum(path)); } finally { File.Delete(path); }
    }
}
