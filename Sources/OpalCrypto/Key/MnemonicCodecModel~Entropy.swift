// MnemonicCodecModel~Entropy.swift

import Foundation

extension MnemonicCodecModel {
    internal static func entropy<Words: Collection>(
        from words: Words,
        language: OpalCrypto.Key.Mnemonic.Word.Language,
        length: OpalCrypto.Key.Mnemonic.Length
    ) throws -> Data where Words.Element == String {
        guard words.count == length.rawValue else {
            throw OpalCrypto.Key.Mnemonic.Error.invalidWordCount(actual: words.count)
        }
        let wordList = try MnemonicWordListRepository.load(language)
        var entropy = Data(count: length.entropyByteCount)
        var nextByte = 0
        var bits: UInt32 = 0
        var bitCount = 0
        // Each index contributes 11 bits, most significant first. The final
        // 4...8 bits belong to the checksum, including a full byte at 24 words.
        for word in words {
            guard let wordIndex = wordList.indexLookup[word] else {
                throw OpalCrypto.Key.Mnemonic.Error.invalidWord(word)
            }
            bits = (bits << 11) | UInt32(wordIndex)
            bitCount += 11
            while bitCount >= 8 && nextByte < entropy.count {
                bitCount -= 8
                entropy[nextByte] = UInt8(truncatingIfNeeded: bits >> bitCount)
                nextByte += 1
            }
        }

        let actualChecksumValue = UInt8(truncatingIfNeeded: bits) & (UInt8.max >> (8 - bitCount))
        let expectedChecksumValue = checksumValue(
            from: entropy,
            count: length.checksumBitCount
        )
        guard expectedChecksumValue == actualChecksumValue else {
            throw OpalCrypto.Key.Mnemonic.Error.invalidChecksum
        }
        return entropy
    }

    static func words(
        from entropy: Data,
        wordList: [OpalCrypto.Key.Mnemonic.Word],
        length: OpalCrypto.Key.Mnemonic.Length
    ) throws -> [OpalCrypto.Key.Mnemonic.Word] {
        guard entropy.count == length.entropyByteCount else {
            throw OpalCrypto.Key.Mnemonic.Error.invalidEntropyLength(actual: entropy.count)
        }

        let checksum = checksumValue(from: entropy, count: length.checksumBitCount)
        var resolvedWords: [OpalCrypto.Key.Mnemonic.Word] = []
        resolvedWords.reserveCapacity(length.rawValue)

        var bits: UInt32 = 0
        var bitCount = 0
        for byte in entropy {
            bits = (bits << 8) | UInt32(byte)
            bitCount += 8
            if bitCount >= 11 {
                bitCount -= 11
                resolvedWords.append(wordList[Int((bits >> bitCount) & 0x7ff)])
            }
        }
        // The remaining entropy bits and checksum always complete one word.
        bits = (bits << length.checksumBitCount) | UInt32(checksum)
        resolvedWords.append(wordList[Int(bits & 0x7ff)])

        return resolvedWords
    }

    static func checksumValue(from entropy: Data, count: Int) -> UInt8 {
        SecureHashAlgorithm256Model.hash(entropy)[0] >> (8 - count)
    }

    static func length(
        forEntropyByteCount count: Int
    ) throws -> OpalCrypto.Key.Mnemonic.Length {
        switch count {
        case 16:
            return .words12
        case 20:
            return .words15
        case 24:
            return .words18
        case 28:
            return .words21
        case 32:
            return .words24
        default:
            throw OpalCrypto.Key.Mnemonic.Error.invalidEntropyLength(actual: count)
        }
    }
}
