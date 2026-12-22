import Foundation

/// Text with interpolated values. Every value becomes "%@", so the lookup key can be read directly from the source code.
public struct Phrase: ExpressibleByStringInterpolation {
    public struct StringInterpolation: StringInterpolationProtocol {
        var key = "", values: [String] = []
        public init(literalCapacity: Int, interpolationCount: Int) {}
        public mutating func appendLiteral(_ literal: String) { key += literal }
        public mutating func appendInterpolation<T>(_ value: T) { key += "%@"; values.append("\(value)") }
    }
    let key: String, values: [String]
    public init(stringLiteral value: String) { key = value; values = [] }
    public init(stringInterpolation i: StringInterpolation) { key = i.key; values = i.values }

    /// Fills in the values. Avoids String(format:), which would trip over "%" in text from the network.
    func filled(_ text: String) -> String {
        let parts = text.components(separatedBy: "%@")
        guard parts.count == values.count + 1 else { return text }
        return zip(parts, values).map { $0 + $1 }.joined() + parts[values.count]
    }
}

public enum Localization {
    /// English is the source language. Follows the language macOS has chosen for the app.
    public static let language = Bundle.main.preferredLocalizations.first.map { $0.hasPrefix("de") ? "de" : "en" } ?? "en"
    static let german = table("de")
    static func table(_ language: String) -> [String: String] {
        Bundle.module.url(forResource: "Localizable", withExtension: "strings", subdirectory: nil, localization: language)
            .flatMap { NSDictionary(contentsOf: $0) as? [String: String] } ?? [:]
    }
    static func text(_ phrase: Phrase, _ language: String) -> String { phrase.filled(language == "de" ? german[phrase.key] ?? phrase.key : phrase.key) }
}

/// Returns the text in the current language. The English text is the key, translations are in Resources/<language>.lproj.
public func L(_ phrase: Phrase) -> String { Localization.text(phrase, Localization.language) }
