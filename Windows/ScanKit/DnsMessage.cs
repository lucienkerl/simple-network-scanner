using System.Text;

namespace ScanKit;

sealed class DnsName(IEnumerable<string> labels) : IEquatable<DnsName>
{
    public readonly string[] Labels = [.. labels];
    public DnsName(string text) : this(text.Split('.', StringSplitOptions.RemoveEmptyEntries)) { }
    public override string ToString() => string.Join(".", Labels);
    public bool Equals(DnsName? o) => o is not null && Labels.SequenceEqual(o.Labels, StringComparer.OrdinalIgnoreCase);
    public override bool Equals(object? o) => Equals(o as DnsName);
    public override int GetHashCode() => Labels.Aggregate(0, (h, l) => HashCode.Combine(h, StringComparer.OrdinalIgnoreCase.GetHashCode(l)));
    /// "_wled._tcp" from "Shelf._wled._tcp.local"
    public string? Service { get { var i = Array.FindLastIndex(Labels, l => l is "_tcp" or "_udp"); return i > 0 ? Labels[i - 1] + "." + Labels[i] : null; } }
}

/// Depending on the type, exactly one of the fields is set.
sealed record DnsRecord(DnsName Name, IPv4? A = null, DnsName? Ptr = null, DnsName? Srv = null, Dictionary<string, string>? Txt = null);

static class DnsMessage
{
    public const ushort A = 1, PTR = 12, TXT = 16, SRV = 33;

    public static byte[] Query(IReadOnlyCollection<(DnsName Name, ushort Type)> questions, ushort id = 0, bool recursion = false, bool unicastReply = false)
    {
        List<byte> o = [(byte)(id >> 8), (byte)id, (byte)(recursion ? 1 : 0), 0, 0, (byte)questions.Count, 0, 0, 0, 0, 0, 0];
        foreach (var (name, type) in questions)
        {
            foreach (var label in name.Labels) { var b = Encoding.UTF8.GetBytes(label); var n = Math.Min(63, b.Length); o.Add((byte)n); o.AddRange(b.AsSpan(0, n)); }
            o.AddRange([0, (byte)(type >> 8), (byte)type, (byte)(unicastReply ? 0x80 : 0), 1]);
        }
        return [.. o];
    }

    public static DnsName ReverseName(IPv4 ip) => new(ip.ToString().Split('.').Reverse().Concat(["in-addr", "arpa"]));

    public static List<DnsRecord> Parse(byte[] d)
    {
        List<DnsRecord> records = [];
        if (d.Length < 12 || (d[2] & 0x80) == 0) return records;
        int U16(int i) => d[i] << 8 | d[i + 1];
        DnsName? Name(int start, out int end)
        {
            List<string> labels = []; int i = start, next = -1, jumps = 0; end = start;
            while (i < d.Length)
            {
                int n = d[i];
                if (n == 0) { end = next >= 0 ? next : i + 1; return new DnsName(labels); }
                if ((n & 0xC0) == 0xC0)
                {
                    if (i + 1 >= d.Length || jumps >= 32) return null;
                    if (next < 0) next = i + 2;
                    i = (n & 0x3F) << 8 | d[i + 1]; jumps++;
                }
                else
                {
                    if (n >= 64 || i + 1 + n > d.Length || labels.Count >= 64) return null;
                    labels.Add(Encoding.UTF8.GetString(d, i + 1, n)); i += 1 + n;
                }
            }
            return null;
        }
        var at = 12;
        for (var q = U16(4); q > 0; q--) { if (Name(at, out var e) is null || e + 4 > d.Length) return records; at = e + 4; }
        for (var n = U16(6) + U16(8) + U16(10); n > 0; n--)
        {
            if (Name(at, out var e) is not { } owner || e + 10 > d.Length) break;
            int type = U16(e), length = U16(e + 8), start = e + 10;
            if (start + length > d.Length) break;
            var record = new DnsRecord(owner);
            switch (type)
            {
                case A when length == 4: record = record with { A = IPv4.From(d.AsSpan(start, 4)) }; break;
                case PTR: record = record with { Ptr = Name(start, out _) }; break;
                case SRV when length > 6: record = record with { Srv = Name(start + 6, out _) }; break;
                case TXT:
                    Dictionary<string, string> pairs = [];
                    for (var j = start; j < start + length;)
                    {
                        int l = d[j]; if (j + 1 + l > start + length) break;
                        var text = Encoding.UTF8.GetString(d, j + 1, l); var eq = text.IndexOf('=');
                        if (eq >= 0) pairs[text[..eq].ToLowerInvariant()] = text[(eq + 1)..];
                        j += 1 + l;
                    }
                    record = record with { Txt = pairs };
                    break;
            }
            records.Add(record);
            at = start + length;
        }
        return records;
    }
}
