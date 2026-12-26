// MnemonicWordListRepository.swift

import Foundation

internal enum MnemonicWordListRepository {

    private static let cache = MnemonicWordListCache()

    internal static func load(
        _ language: OpalCrypto.Key.Mnemonic.Word.Language
    ) throws -> WordListData {
        try cache.load(language: language) {
            try makeWordListData(language: language)
        }
    }

    private static func makeWordListData(
        language: OpalCrypto.Key.Mnemonic.Word.Language
    ) throws -> WordListData {
        guard let resourceURL = Bundle.module.url(
            forResource: language.resourceName,
            withExtension: "txt"
        ) else {
            throw OpalCrypto.Key.Mnemonic.Error.wordListResourceMissing(language: language)
        }

        let resourceContents = try String(contentsOf: resourceURL, encoding: .utf8)
        let words = resourceContents
            .split(whereSeparator: \.isNewline)
            .map(String.init)
        return try makeWordListData(words: words, language: language)
    }

    internal static func makeWordListData(
        words: [String],
        language: OpalCrypto.Key.Mnemonic.Word.Language
    ) throws -> WordListData {
        guard words.count == 2048 else {
            throw OpalCrypto.Key.Mnemonic.Error.invalidWordList(
                language: language,
                actualCount: words.count
            )
        }
        var normalizedWords: [OpalCrypto.Key.Mnemonic.Word] = []
        normalizedWords.reserveCapacity(words.count)
        var indexLookup = [String: Int](minimumCapacity: words.count)
        for (index, text) in words.enumerated() {
            let word = OpalCrypto.Key.Mnemonic.Word(text)
            guard !word.text.isEmpty, !word.text.contains(where: \.isWhitespace) else {
                throw OpalCrypto.Key.Mnemonic.Error.invalidWordList(
                    language: language,
                    actualCount: words.count
                )
            }
            normalizedWords.append(word)
            indexLookup[word.text] = index
        }
        guard indexLookup.count == 2048 else {
            throw OpalCrypto.Key.Mnemonic.Error.invalidWordList(
                language: language,
                actualCount: indexLookup.count
            )
        }
        guard zip(normalizedWords, normalizedWords.dropFirst()).allSatisfy({ $0.text < $1.text }) else {
            throw OpalCrypto.Key.Mnemonic.Error.invalidWordList(
                language: language,
                actualCount: words.count
            )
        }

        return WordListData(words: normalizedWords, indexLookup: indexLookup)
    }
}
