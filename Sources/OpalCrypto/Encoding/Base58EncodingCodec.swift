// Base58EncodingCodec.swift

import Foundation

internal struct Base58EncodingCodec {
    private static let alphabet = Array("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".utf8)
    private static let asciiLookup: [UInt8] = {
        var lookup = Array(repeating: UInt8.max, count: 256)
        for (index, byte) in alphabet.enumerated() {
            lookup[Int(byte)] = UInt8(index)
        }
        return lookup
    }()

    // 58^5 is the largest power that fits in one 32-bit word.
    private static let digitsPerGroup = 5
    private static let groupRadix: UInt64 = 656_356_768

    internal static func encode(_ data: Data) -> String {
        var value = LargeUnsignedIntegerArithmeticModel(data)
        let significantBytes = value.serializedByteCount
        let leadingZeroBytes = data.count - significantBytes
        // Two significant bytes fit in three digits. Fill from the right so
        // each leading zero byte can keep its initial '1'.
        var encoded = [UInt8](repeating: alphabet[0], count: data.count + (significantBytes + 1) / 2)
        var start = encoded.endIndex
        while !value.isZero {
            var group = value.divide(by: groupRadix)
            for _ in 0..<digitsPerGroup {
                let digit = group.quotientAndRemainder(dividingBy: 58)
                start -= 1
                encoded[start] = alphabet[Int(digit.remainder)]
                group = digit.quotient
                if group == 0 && value.isZero { break }
            }
        }
        return String(decoding: encoded[(start - leadingZeroBytes)...], as: UTF8.self)
    }

    internal static func decode(
        _ base58: String,
        maximumDecodedByteCount: Int
    ) throws -> Data {
        guard maximumDecodedByteCount >= 0 else {
            throw Error.invalidMaximumDecodedByteCount(actual: maximumDecodedByteCount)
        }

        var total = LargeUnsignedIntegerArithmeticModel.zero
        var leadingOneCount = 0
        var remainingBytes = maximumDecodedByteCount
        var input = base58.utf8.makeIterator()
        while let byte = input.next() {
            if total.isZero && byte == alphabet[0] {
                leadingOneCount += 1
            } else {
                var group = try digit(for: byte)
                var multiplier: UInt64 = 58
                // A group grows the magnitude by at most four bytes. Near
                // the limit, check each digit before reading any later text.
                if remainingBytes >= 4 {
                    for _ in 1..<digitsPerGroup {
                        guard let next = input.next() else { break }
                        group = group * 58 + (try digit(for: next))
                        multiplier *= 58
                    }
                }
                total.multiply(by: multiplier)
                total.add(group)
            }
            remainingBytes = maximumDecodedByteCount - leadingOneCount - total.serializedByteCount
            guard remainingBytes >= 0 else {
                throw Error.decodedDataExceedsMaximumByteCount(
                    maximum: maximumDecodedByteCount
                )
            }
        }

        guard leadingOneCount > 0 else { return total.serialize() }
        var decoded = Data(repeating: 0, count: leadingOneCount)
        decoded.append(total.serialize())
        return decoded
    }

    private static func digit(for byte: UInt8) throws -> UInt64 {
        let digit = asciiLookup[Int(byte)]
        guard digit != UInt8.max else { throw Error.invalidCharacterFound }
        return UInt64(digit)
    }
}
