// MnemonicCodecModel~Parsing.swift

import Foundation

extension MnemonicCodecModel {
    static let maximumSupportedWordCount = 24
    static let maximumPhraseByteCount = 8_192
    static let maximumWordByteCount = 256

    static func wordSlices(in phrase: String) -> [Substring] {
        phrase.split(
            maxSplits: maximumSupportedWordCount,
            whereSeparator: \.isWhitespace
        )
    }

    internal static func parse(
        phrase: String,
        rawWordSlices: [Substring],
        language: OpalCrypto.Key.Mnemonic.Word.Language?
    ) throws -> ParsedMnemonic {
        guard rawWordSlices.count <= maximumSupportedWordCount else {
            throw OpalCrypto.Key.Mnemonic.Error.wordCountExceedsMaximum(
                maximum: maximumSupportedWordCount
            )
        }

        let phraseByteCount = phrase.utf8.count
        guard phraseByteCount <= maximumPhraseByteCount else {
            throw OpalCrypto.Key.Mnemonic.Error.phraseByteCountExceedsMaximum(
                maximum: maximumPhraseByteCount,
                actual: phraseByteCount
            )
        }
        for rawWord in rawWordSlices {
            let wordByteCount = rawWord.utf8.count
            guard wordByteCount <= maximumWordByteCount else {
                throw OpalCrypto.Key.Mnemonic.Error.wordByteCountExceedsMaximum(
                    maximum: maximumWordByteCount,
                    actual: wordByteCount
                )
            }
        }

        // Compatibility decomposition can introduce separators. ASCII input
        // already has its final word boundaries.
        let normalizedWordSlices = phrase.utf8.allSatisfy { $0 < 0x80 }
            ? rawWordSlices
            : wordSlices(in: normalizePhrase(phrase))
        guard normalizedWordSlices.count <= maximumSupportedWordCount else {
            throw OpalCrypto.Key.Mnemonic.Error.wordCountExceedsMaximum(
                maximum: maximumSupportedWordCount
            )
        }
        let normalizedWords = normalizedWordSlices.map {
            OpalCrypto.Key.Mnemonic.Word(String($0))
        }
        return try parse(words: normalizedWords, language: language)
    }

    internal static func parse(
        words: [OpalCrypto.Key.Mnemonic.Word],
        language: OpalCrypto.Key.Mnemonic.Word.Language?
    ) throws -> ParsedMnemonic {
        let length = try length(forWordCount: words.count)
        let wordTexts = words.lazy.map(\.text)

        if let language {
            _ = try entropy(from: wordTexts, language: language, length: length)
            return ParsedMnemonic(words: words, length: length, language: language)
        }

        var matches: [ParsedMnemonic] = []
        var foundChecksumMismatch = false
        var firstInvalidWord: String?

        for candidateLanguage in OpalCrypto.Key.Mnemonic.Word.Language.allCases {
            do {
                _ = try entropy(from: wordTexts, language: candidateLanguage, length: length)
                matches.append(
                    ParsedMnemonic(
                        words: words,
                        length: length,
                        language: candidateLanguage
                    )
                )
            } catch let error as OpalCrypto.Key.Mnemonic.Error {
                switch error {
                case .invalidChecksum:
                    foundChecksumMismatch = true
                case .invalidWord(let word):
                    firstInvalidWord = firstInvalidWord ?? word
                default:
                    break
                }
            }
        }

        if matches.count == 1, let match = matches.first {
            return match
        }
        if matches.count > 1 {
            throw OpalCrypto.Key.Mnemonic.Error.ambiguousLanguage
        }
        if foundChecksumMismatch {
            throw OpalCrypto.Key.Mnemonic.Error.invalidChecksum
        }
        throw OpalCrypto.Key.Mnemonic.Error.invalidWord(firstInvalidWord ?? "")
    }

    static func length(forWordCount count: Int) throws -> OpalCrypto.Key.Mnemonic.Length {
        guard let length = OpalCrypto.Key.Mnemonic.Length(rawValue: count) else {
            throw OpalCrypto.Key.Mnemonic.Error.invalidWordCount(actual: count)
        }
        return length
    }
}
