using System.Numerics;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ScanKit;

[JsonConverter(typeof(IPv4Converter))]
public readonly record struct IPv4(uint Raw) : IComparable<IPv4>
{
    public static IPv4? Parse(string text)
    {
        var parts = text.Split('.');
        if (parts.Length != 4) return null;
        uint value = 0;
        foreach (var part in parts)
        {
            if (part.Length is < 1 or > 3 || !part.All(char.IsAsciiDigit) || !byte.TryParse(part, out var octet)) return null;
            value = value << 8 | octet;
        }
        return new IPv4(value);
    }
    /// Nur für feste Werte im Quelltext und in Tests.
    public static IPv4 Of(string text) => Parse(text) ?? throw new FormatException(text);
    public static IPv4 From(ReadOnlySpan<byte> b) => new((uint)b[0] << 24 | (uint)b[1] << 16 | (uint)b[2] << 8 | b[3]);
    public static IPv4 From(System.Net.IPAddress a) => From(a.MapToIPv4().GetAddressBytes());

    public byte[] Bytes => [(byte)(Raw >> 24), (byte)(Raw >> 16), (byte)(Raw >> 8), (byte)Raw];
    public System.Net.IPAddress Address => new(Bytes);
    public override string ToString() => $"{Raw >> 24}.{Raw >> 16 & 255}.{Raw >> 8 & 255}.{Raw & 255}";
    public int CompareTo(IPv4 other) => Raw.CompareTo(other.Raw);

    /// RFC 1918, Link-Local und der Tailscale-Bereich 100.64/10.
    public bool IsPrivate => Raw >> 24 == 10 || Raw >> 20 == 0xAC1 || Raw >> 16 == 0xC0A8 || IsLinkLocal || Raw >> 22 == 0x191;
    public bool IsLinkLocal => Raw >> 16 == 0xA9FE;
}

sealed class IPv4Converter : JsonConverter<IPv4>
{
    public override IPv4 Read(ref Utf8JsonReader r, Type t, JsonSerializerOptions o) => IPv4.Parse(r.GetString() ?? "") ?? throw new JsonException();
    public override void Write(Utf8JsonWriter w, IPv4 v, JsonSerializerOptions o) => w.WriteStringValue(v.ToString());
}

public readonly record struct Cidr
{
    public IPv4 Base { get; }
    public int Prefix { get; }
    public Cidr(IPv4 address, int prefix) { Prefix = Math.Clamp(prefix, 0, 32); Base = new IPv4(address.Raw & Mask(Prefix)); }

    public static uint Mask(int prefix) => prefix == 0 ? 0 : uint.MaxValue << (32 - prefix);
    public static int PrefixOf(IPv4 mask) => BitOperations.PopCount(mask.Raw);
    public override string ToString() => $"{Base}/{Prefix}";
    public bool Contains(IPv4 ip) => (ip.Raw & Mask(Prefix)) == Base.Raw;
    public IPv4 Broadcast => new(Base.Raw | ~Mask(Prefix));
    /// Nutzbare Adressen, ohne Netz- und Broadcast-Adresse.
    public Interval Hosts => Prefix >= 31 ? new(Base.Raw, Broadcast.Raw) : new(Base.Raw + 1, Broadcast.Raw - 1);
}

public readonly record struct Interval(uint Low, uint High)
{
    public long Count => (long)High - Low + 1;
    public bool Contains(uint v) => v >= Low && v <= High;
}

/// Sortierte, zusammengefasste Zahlenbereiche. Dient für IP-Adressen und Ports.
public sealed class IntervalSet : IEquatable<IntervalSet>
{
    public List<Interval> Ranges { get; }
    [JsonConstructor] public IntervalSet(List<Interval> ranges)
    {
        Ranges = [];
        foreach (var r in (ranges ?? []).OrderBy(r => r.Low))
        {
            if (Ranges.Count > 0 && r.Low <= (ulong)Ranges[^1].High + 1) Ranges[^1] = new(Ranges[^1].Low, Math.Max(Ranges[^1].High, r.High));
            else Ranges.Add(r);
        }
    }
    public IntervalSet() : this([]) { }
    public IntervalSet(Interval range) : this([range]) { }
    [JsonIgnore] public bool IsEmpty => Ranges.Count == 0;
    [JsonIgnore] public long Count => Ranges.Sum(r => r.Count);
    [JsonIgnore] public IEnumerable<uint> Values { get { foreach (var r in Ranges) for (ulong v = r.Low; v <= r.High; v++) yield return (uint)v; } }
    public bool Contains(uint v) { foreach (var r in Ranges) if (r.Contains(v)) return true; return false; }
    public IntervalSet Union(IntervalSet other) => new([.. Ranges, .. other.Ranges]);
    public bool Equals(IntervalSet? other) => other is not null && Ranges.SequenceEqual(other.Ranges);
    public override bool Equals(object? o) => Equals(o as IntervalSet);
    public override int GetHashCode() => Ranges.Aggregate(0, HashCode.Combine);
}

public sealed class InputError(string message) : Exception(message);

public static class InputParser
{
    public const int MaxAddresses = 65_536;

    static IEnumerable<string> Tokens(string text) =>
        System.Text.RegularExpressions.Regex.Replace(text, @"\s*[-–]\s*", "-").Split([',', ';', ' ', '\t', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries);

    public static IntervalSet Addresses(string text)
    {
        List<Interval> ranges = [];
        foreach (var token in Tokens(text))
        {
            var bad = new InputError($"„{token}“ ist kein gültiger Bereich. Beispiele: 10.0.0.0/24 oder 10.0.1.50-120");
            if (token.Contains('/'))
            {
                var p = token.Split('/');
                if (p.Length != 2 || IPv4.Parse(p[0]) is not { } ip || !p[1].All(char.IsAsciiDigit) || !int.TryParse(p[1], out var prefix) || prefix > 32) throw bad;
                ranges.Add(new Cidr(ip, prefix).Hosts);
            }
            else if (token.Contains('-'))
            {
                var p = token.Split('-');
                if (p.Length != 2 || IPv4.Parse(p[0]) is not { } low) throw bad;
                var high = IPv4.Parse(p[1]) ?? (p[1].Length > 0 && p[1].All(char.IsAsciiDigit) && byte.TryParse(p[1], out var last) ? new IPv4(low.Raw & 0xFFFFFF00 | last) : null);
                if (high is not { } h || h.Raw < low.Raw) throw bad;
                ranges.Add(new(low.Raw, h.Raw));
            }
            else ranges.Add(IPv4.Parse(token) is { } ip ? new(ip.Raw, ip.Raw) : throw bad);
        }
        if (ranges.Count == 0) throw new InputError("Gib einen Bereich ein, z. B. 10.0.0.0/24.");
        var set = new IntervalSet(ranges);
        return set.Count <= MaxAddresses ? set : throw new InputError("Der Bereich ist zu groß. Möglich sind höchstens 65.536 Adressen.");
    }

    public static IntervalSet Ports(string text)
    {
        List<Interval> ranges = [];
        foreach (var token in Tokens(text))
        {
            var p = token.Split('-').Select(t => t.Length > 0 && t.All(char.IsAsciiDigit) && uint.TryParse(t, out var n) ? n : 0).ToArray();
            if (p.Length > 2 || p[0] < 1 || p[^1] > 65_535 || p[0] > p[^1]) throw new InputError($"„{token}“ ist kein gültiger Port. Beispiele: 8006 oder 9000-9010");
            ranges.Add(new(p[0], p[^1]));
        }
        return new IntervalSet(ranges);
    }
}
