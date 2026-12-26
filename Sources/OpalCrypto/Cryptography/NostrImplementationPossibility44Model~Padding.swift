// NostrImplementationPossibility44Model~Padding.swift

import Foundation

extension NostrImplementationPossibility44Model {
    static func pad(
        _ plaintext: String,
        maximumPlaintextByteCount: Int
    ) throws -> Data {
        let plaintextByteCount = plaintext.utf8.count
        try validatePlaintextByteCount(
            plaintextByteCount,
            maximumPlaintextByteCount: maximumPlaintextByteCount
        )
        let paddedCount = ciphertextByteCount(forPlaintextByteCount: plaintextByteCount)
        // The padded bytes and base64 output can be larger than Int.max
        // on 32-bit watchOS. Check both before allocating either buffer.
        let wireCount = paddedCount + UInt64(1 + nonceByteCount + authenticationCodeByteCount)
        guard let byteCount = Int(exactly: paddedCount),
              ((wireCount + 2) / 3) * 4 <= UInt64(Int.max) else {
            throw Error.invalidPayload
        }
        var padded = Data(capacity: byteCount)
        if plaintextByteCount < 65_536 {
            padded.append(UInt8(truncatingIfNeeded: plaintextByteCount >> 8))
            padded.append(UInt8(truncatingIfNeeded: plaintextByteCount))
        } else {
            padded.append(contentsOf: [0, 0])
            padded.append(UInt8(truncatingIfNeeded: plaintextByteCount >> 24))
            padded.append(UInt8(truncatingIfNeeded: plaintextByteCount >> 16))
            padded.append(UInt8(truncatingIfNeeded: plaintextByteCount >> 8))
            padded.append(UInt8(truncatingIfNeeded: plaintextByteCount))
        }
        padded.append(contentsOf: plaintext.utf8)
        padded.count = byteCount // Growing Data zero-fills the padding.
        return padded
    }

    static func unpad(
        _ padded: Data,
        maximumPlaintextByteCount: Int
    ) throws -> Data {
        guard padded.count >= 2 else {
            throw Error.invalidPadding
        }
        let firstLength = (Int(padded[padded.startIndex]) << 8)
            | Int(padded[padded.startIndex + 1])
        let prefixLength: Int
        let plaintextLength: Int
        if firstLength == 0 {
            guard padded.count >= 6 else {
                throw Error.invalidPadding
            }
            prefixLength = 6
            let declared = padded[padded.startIndex + 2 ..< padded.startIndex + 6]
                .reduce(UInt32.zero) { ($0 << 8) | UInt32($1) }
            guard let length = Int(exactly: declared), length >= 65_536 else {
                throw Error.invalidPadding
            }
            plaintextLength = length
        } else {
            prefixLength = 2
            plaintextLength = firstLength
        }
        try validatePlaintextByteCount(
            plaintextLength,
            maximumPlaintextByteCount: maximumPlaintextByteCount
        )
        let expectedByteCount = ciphertextByteCount(forPlaintextByteCount: plaintextLength)
        guard UInt64(padded.count) == expectedByteCount,
              plaintextLength <= padded.count - prefixLength else {
            throw Error.invalidPadding
        }
        let plaintextStart = padded.startIndex + prefixLength
        let plaintextEnd = plaintextStart + plaintextLength
        guard padded[plaintextEnd...].allSatisfy({ $0 == 0 }) else {
            throw Error.invalidPadding
        }
        return padded[plaintextStart ..< plaintextEnd]
    }

    static func ciphertextByteCount(forPlaintextByteCount count: Int) -> UInt64 {
        paddedPlaintextByteCount(count) + (count < 65_536 ? 2 : 6)
    }

    static func paddedPlaintextByteCount(_ plaintextByteCount: Int) -> UInt64 {
        if plaintextByteCount <= 32 {
            return 32
        }
        let length = UInt64(plaintextByteCount)
        let nextPowerOfTwo = UInt64(1) << (UInt64.bitWidth - (length - 1).leadingZeroBitCount)
        let chunkByteCount = nextPowerOfTwo <= 256
            ? 32
            : nextPowerOfTwo / 8
        return chunkByteCount * (((length - 1) / chunkByteCount) + 1)
    }
}
