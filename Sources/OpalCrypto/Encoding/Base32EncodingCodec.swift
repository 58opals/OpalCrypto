// Base32EncodingCodec.swift

import Foundation

internal struct Base32EncodingCodec {
    private static let alphabet = Array("qpzry9x8gf2tvdw0s3jn54khce6mua7l".utf8)

    private struct Symbol {
        var digit = UInt8.max
        var letterCase: UInt8 = 0
    }

    private static let asciiLookup: [Symbol] = {
        var lookup = Array(repeating: Symbol(), count: 256)
        // Mixed case includes ASCII letters outside the digit alphabet.
        for byte in 0x61...0x7A { lookup[byte].letterCase = 1 }
        for byte in 0x41...0x5A { lookup[byte].letterCase = 2 }
        for (index, asciiValue) in alphabet.enumerated() {
            lookup[Int(asciiValue)].digit = UInt8(index)
            if (0x61...0x7A).contains(asciiValue) {
                lookup[Int(asciiValue - 0x20)].digit = UInt8(index)
            }
        }
        return lookup
    }()

    internal static func encodeBytes(_ data: Data) -> String {
        let magnitude = data.drop(while: { $0 == 0 })
        let leadingZeroCount = data.count - magnitude.count
        // Right-align five-bit digits. Every complete group of five bytes fills eight digits.
        let partialBits = magnitude.count % 5 * 8
        let partialDigits = (partialBits + 4) / 5
        var output = [UInt8]()
        output.reserveCapacity(leadingZeroCount + magnitude.count / 5 * 8 + partialDigits)
        output.append(contentsOf: repeatElement(alphabet[0], count: leadingZeroCount))

        var buffer: UInt16 = 0
        var bufferedBits = partialDigits * 5 - partialBits
        for byte in magnitude {
            buffer = (buffer << 8) | UInt16(byte)
            bufferedBits += 8
            while bufferedBits >= 5 {
                bufferedBits -= 5
                let digit = Int((buffer &>> bufferedBits) & 31)
                // Only whole leading zero bytes contribute zero digits before the magnitude.
                if digit != 0 || output.count > leadingZeroCount {
                    output.append(alphabet[digit])
                }
            }
        }
        return String(decoding: output, as: UTF8.self)
    }

    internal static func encodeFiveBitValues(
        _ values: OpalCrypto.Encoding.FiveBitValues
    ) -> String {
        String(decoding: values.rawRepresentation.map { alphabet[Int($0)] }, as: UTF8.self)
    }

    internal static func decode(
        _ string: String,
        interpretedAsFiveBitValues: Bool,
        maximumDecodedByteCount: Int?
    ) throws -> Data {
        // Reuse contiguous UTF-8 storage across the validation and unpacking passes.
        // Keep bridged strings on their original view without copying an untrusted input.
        if let decoded = try string.utf8.withContiguousStorageIfAvailable({ input in
            try decode(
                input,
                interpretedAsFiveBitValues: interpretedAsFiveBitValues,
                maximumDecodedByteCount: maximumDecodedByteCount
            )
        }) {
            return decoded
        }
        return try decode(
            string.utf8,
            interpretedAsFiveBitValues: interpretedAsFiveBitValues,
            maximumDecodedByteCount: maximumDecodedByteCount
        )
    }

    private static func decode(
        _ input: some Collection<UInt8>,
        interpretedAsFiveBitValues: Bool,
        maximumDecodedByteCount: Int?
    ) throws -> Data {
        // Mixed case anywhere takes precedence. Remember the first bad
        // digit so the byte budget can still fail on an earlier prefix.
        var cases: UInt8 = 0
        var firstInvalid = input.endIndex
        for index in input.indices {
            let symbol = asciiLookup[Int(input[index])]
            cases |= symbol.letterCase
            guard cases != 3 else { throw Error.invalidCharacterFound }
            if symbol.digit == .max, firstInvalid == input.endIndex {
                firstInvalid = index
            }
        }
        switch interpretedAsFiveBitValues {
        case true:
            guard firstInvalid == input.endIndex else { throw Error.invalidCharacterFound }
            var data = Data(count: input.count)
            // SAFETY: There is exactly one output byte per validated digit.
            data.withUnsafeMutableBytes { (output: UnsafeMutableRawBufferPointer) in
                for (offset, ascii) in input.enumerated() {
                    output[offset] = asciiLookup[Int(ascii)].digit
                }
            }
            return data
        case false:
            guard let maximumDecodedByteCount, maximumDecodedByteCount >= 0 else {
                throw Error.invalidMaximumDecodedByteCount(
                    actual: maximumDecodedByteCount ?? -1
                )
            }
            return try decodeBytes(
                validPrefix: input[..<firstInvalid],
                hasInvalidCharacter: firstInvalid != input.endIndex,
                maximumDecodedByteCount: maximumDecodedByteCount
            )
        }
    }

    private static func decodeBytes(
        validPrefix: some Collection<UInt8>,
        hasInvalidCharacter: Bool,
        maximumDecodedByteCount: Int
    ) throws -> Data {
        // Each leading zero digit denotes a whole zero byte.
        let magnitude = validPrefix.drop(while: { asciiLookup[Int($0)].digit == 0 })
        let digitCount = magnitude.count
        let leadingZeroCount = validPrefix.count - digitCount

        // Eight digits occupy five bytes. The first digit's high zero bits
        // are padding, so only the remainder can affect the byte rounding.
        let firstDigitPadding = magnitude.first.map {
            asciiLookup[Int($0)].digit.leadingZeroBitCount - 3
        } ?? 0
        let remainderBits = digitCount % 8 * 5
        let remainderBytes = (remainderBits + 7 - firstDigitPadding) / 8
        let byteCount = leadingZeroCount + digitCount / 8 * 5 + remainderBytes
        guard byteCount <= maximumDecodedByteCount else {
            throw Error.decodedDataExceedsMaximumByteCount(maximum: maximumDecodedByteCount)
        }
        guard !hasInvalidCharacter else { throw Error.invalidCharacterFound }

        var output = Data(count: byteCount)
        // SAFETY: The byte count above accounts for complete and partial
        // groups of the validated digits. Data zero-fills the prefix.
        output.withUnsafeMutableBytes { (bytes: UnsafeMutableRawBufferPointer) in
            var position = leadingZeroCount
            var buffer: UInt16 = 0
            // Replace the first digit's high padding with the padding for a whole byte.
            var bufferedBits = remainderBytes * 8 - remainderBits
            for ascii in magnitude {
                buffer = (buffer << 5) | UInt16(asciiLookup[Int(ascii)].digit)
                bufferedBits += 5
                if bufferedBits >= 8 {
                    bufferedBits -= 8
                    bytes[position] = UInt8(truncatingIfNeeded: buffer &>> bufferedBits)
                    position += 1
                }
            }
            assert(position == bytes.count)
        }
        return output
    }
}
