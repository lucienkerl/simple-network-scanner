using static ScanKit.Localization;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
namespace ScanKit.Tests;

public class LocalizationTests
{
    /// All other tests compare English texts, whatever language the computer uses.
    [ModuleInitializer] internal static void UseEnglish() => Language = "en";

    [Fact] public void German()
    {
        Assert.Equal("SSH öffnen (Port 22)", Localization.Text($"Open {"SSH"} (Port {22})", "de")); Assert.Equal("Open SSH (Port 22)", Localization.Text($"Open {"SSH"} (Port {22})", "en"));
        Assert.Equal("SNMP meldet: 100 %@ load", Localization.Text($"SNMP reports: {"100 %@ load"}", "de")); Assert.Equal("Speichern", Localization.Lookup("Save", "de"));
    }
    /// Every text in the source code needs a German translation with the same number of values.
    [Fact] public void Complete()
    {
        foreach (var (key, value) in Shared.Concat(Own)) Assert.True(key.Split("%@").Length == value.Split("%@").Length, key);
        HashSet<string> used = [];
        foreach (var folder in new[] { "App", "ScanKit" })
            foreach (var file in Directory.EnumerateFiles(Path.Combine(Root(), "..", folder)))
            {
                if (file.EndsWith(".xaml")) used.UnionWith(Regex.Matches(File.ReadAllText(file), @"local:Tr Key='([^']*)'").Select(m => m.Groups[1].Value));
                else if (file.EndsWith(".cs") && !file.EndsWith("Localization.cs")) used.UnionWith(Keys(File.ReadAllText(file)));
            }
        Assert.True(used.Count > 200, used.Count.ToString());
        Assert.Equal([], used.Where(k => !Own.ContainsKey(k) && !Shared.ContainsKey(k)).Order()); Assert.Equal([], Own.Keys.Where(k => !used.Contains(k)).Order());
    }
    static string Root([CallerFilePath] string file = "") => Path.GetDirectoryName(file)!;

    /// Reads the keys of all L("…") and L($"…") calls, including nested ones.
    static IEnumerable<string> Keys(string source)
    {
        foreach (Match call in Regex.Matches(source, @"(?<!\w)L\((\$?)"""))
        {
            var key = new System.Text.StringBuilder(); var depth = 0;
            for (var i = call.Index + call.Length; ; i++)
            {
                var c = source[i];
                if (depth == 0) { if (c == '"') break; if (c == '{' && call.Groups[1].Length > 0) { depth = 1; key.Append("%@"); } else key.Append(c); continue; }
                if (c == '{') depth++; else if (c == '}') depth--;
            }
            yield return key.ToString();
        }
    }
}
