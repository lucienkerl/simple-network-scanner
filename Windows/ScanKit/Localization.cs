global using static ScanKit.Localization;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.RegularExpressions;
namespace ScanKit;

/// Text with interpolated values. Every value becomes "%@" in the lookup key, as in the Mac app.
[InterpolatedStringHandler]
public readonly struct Phrase(int literalLength, int formattedCount)
{
    readonly StringBuilder key = new(literalLength + 2 * formattedCount); readonly List<string> values = new(formattedCount);
    public void AppendLiteral(string s) => key.Append(s);
    public void AppendFormatted<T>(T value, string? format = null) { key.Append("%@"); values.Add(value is IFormattable f ? f.ToString(format, CultureInfo.CurrentCulture) : value?.ToString() ?? ""); }
    internal string In(string language)
    {
        var parts = Localization.Lookup(key.ToString(), language).Split("%@"); var text = new StringBuilder(parts[0]);
        for (var i = 1; i < parts.Length; i++) text.Append(values.ElementAtOrDefault(i - 1)).Append(parts[i]);
        return text.ToString();
    }
}

public static partial class Localization
{
    /// English is the source language. Follows the display language of Windows.
    public static string Language { get; set; } = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "de" ? "de" : "en";
    /// The table of the Mac app, plus texts that exist only on Windows or read differently there.
    internal static readonly Dictionary<string, string> Shared = Table("shared.strings"), Own = Table("windows.strings");

    internal static string Lookup(string key, string language) => language == "de" ? Own.GetValueOrDefault(key) ?? Shared.GetValueOrDefault(key) ?? key : key;
    internal static string Text(Phrase phrase, string language) => phrase.In(language);

    /// Returns the text in the current language. The English text is the key.
    public static string L(string key) => Lookup(key, Language);
    public static string L(Phrase phrase) => phrase.In(Language);

    static Dictionary<string, string> Table(string resource)
    {
        using var reader = new StreamReader(typeof(Localization).Assembly.GetManifestResourceStream(resource)!);
        return Entry().Matches(reader.ReadToEnd()).ToDictionary(m => Unescape(m.Groups[1].Value), m => Unescape(m.Groups[2].Value));
        static string Unescape(string s) => s.Replace("\\n", "\n").Replace("\\\"", "\"");
    }
    [GeneratedRegex(@"^""((?:[^""\\]|\\.)*)"" = ""((?:[^""\\]|\\.)*)"";", RegexOptions.Multiline)] private static partial Regex Entry();
}
