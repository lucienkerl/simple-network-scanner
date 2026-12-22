using System.Security.Cryptography;
using System.Text.Json;
namespace ScanKit;

/// The latest version published on GitHub.
public sealed record Release(string Version, IReadOnlyDictionary<string, Release.File> Files)
{
    public sealed record File(Uri Url, string Sha256, long Size);
    public static readonly Uri Latest = new("https://api.github.com/repos/lucienkerl/simple-network-scanner/releases/latest"), Page = new("https://github.com/lucienkerl/simple-network-scanner/releases/latest");

    /// Reads GitHub's response. Files without a checksum are left out, because they could not be verified.
    public static Release? Parse(string json)
    {
        try
        {
            using var document = JsonDocument.Parse(json); var root = document.RootElement;
            var tag = root.GetProperty("tag_name").GetString()!; var version = tag.StartsWith('v') ? tag[1..] : tag;
            if (Numbers(version) is null) return null;
            Dictionary<string, File> files = [];
            foreach (var a in root.GetProperty("assets").EnumerateArray())
                if (a.TryGetProperty("digest", out var digest) && digest.GetString() is { } d && d.StartsWith("sha256:"))
                    files[a.GetProperty("name").GetString()!] = new(new(a.GetProperty("browser_download_url").GetString()!), d[7..].ToLowerInvariant(), a.GetProperty("size").GetInt64());
            return new(version, files);
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException or UriFormatException or ArgumentNullException or NullReferenceException or FormatException) { return null; }
    }

    public bool IsNewer(string current)
    {
        if (Numbers(Version) is not { } fresh || Numbers(current) is not { } old) return false;
        for (var i = 0; i < Math.Max(fresh.Length, old.Length); i++)
        {
            int a = fresh.ElementAtOrDefault(i), b = old.ElementAtOrDefault(i);
            if (a != b) return a > b;
        }
        return false;
    }
    static int[]? Numbers(string text)
    {
        var parts = text.Split('.').Select(p => p.Length is > 0 and < 9 && p.All(char.IsAsciiDigit) ? int.Parse(p) : -1).ToArray();
        return parts.Contains(-1) ? null : parts;
    }

    public static async Task<string> Checksum(string path)
    {
        await using var stream = System.IO.File.OpenRead(path);
        return Convert.ToHexStringLower(await SHA256.HashDataAsync(stream));
    }
}
