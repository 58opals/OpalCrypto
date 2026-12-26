// RSABSSAInteger.swift

import Foundation

/// Variable-width unsigned arithmetic used only for RFC 9474 client blinding.
///
/// Private-key RSA operations remain in Security.framework. This type handles
/// the public-modulus multiplication and inversion that SecKey does not expose.
internal struct RSABSSAInteger: Comparable, Sendable {
    private var words: [UInt64]

    internal static let zero = Self(words: [])
    internal static let one = Self(words: [1])

    internal init(bigEndianRepresentation: Data) {
        let resolvedWords = bigEndianRepresentation.withUnsafeBytes { bytes in
            var result: [UInt64] = []
            result.reserveCapacity(bytes.count / 8 + (bytes.count % 8 == 0 ? 0 : 1))
            var end = bytes.count
            // SAFETY: Read only full words relative to the borrowed slice,
            // whose first byte need not be aligned. Decode the prefix separately.
            while end >= 8 {
                end -= 8
                let word = bytes.loadUnaligned(fromByteOffset: end, as: UInt64.self)
                result.append(UInt64(bigEndian: word))
            }
            if end > 0 {
                var prefix: UInt64 = 0
                for byte in bytes.prefix(end) {
                    prefix = (prefix << 8) | UInt64(byte)
                }
                result.append(prefix)
            }
            return result
        }
        self.init(words: resolvedWords)
    }

    internal var isZero: Bool { words.isEmpty }
    internal var isOne: Bool { words.count == 1 && words[0] == 1 }
    internal var isEven: Bool { words.first.map { $0 & 1 == 0 } ?? true }

    internal var bitCount: Int {
        guard let mostSignificantWord = words.last else { return 0 }
        return (words.count - 1) * UInt64.bitWidth
            + (UInt64.bitWidth - mostSignificantWord.leadingZeroBitCount)
    }

    internal func isBitSet(at index: Int) -> Bool {
        guard index >= 0 else { return false }
        let wordIndex = index / UInt64.bitWidth
        guard wordIndex < words.count else { return false }
        return words[wordIndex] & (UInt64(1) << (index % UInt64.bitWidth)) != 0
    }

    internal func bigEndianRepresentation(paddedTo byteCount: Int) -> Data? {
        guard byteCount >= (bitCount + 7) / 8 else { return nil }
        var result = Data(count: byteCount)
        result.withUnsafeMutableBytes { bytes in
            // SAFETY: The size check admits every significant byte. Store
            // full words from the end and leave unused leading bytes zero.
            var end = bytes.count
            for word in words {
                if end >= 8 {
                    end -= 8
                    bytes.storeBytes(of: word.bigEndian, toByteOffset: end, as: UInt64.self)
                } else {
                    var prefix = word
                    for offset in (0 ..< end).reversed() {
                        bytes[offset] = UInt8(truncatingIfNeeded: prefix)
                        prefix >>= 8
                    }
                }
            }
        }
        return result
    }

    internal static func < (lhs: Self, rhs: Self) -> Bool {
        guard lhs.words.count == rhs.words.count else {
            return lhs.words.count < rhs.words.count
        }
        for index in lhs.words.indices.reversed()
        where lhs.words[index] != rhs.words[index] {
            return lhs.words[index] < rhs.words[index]
        }
        return false
    }

    internal func adding(_ other: Self) -> Self {
        let resultCount = max(words.count, other.words.count)
        var result = [UInt64](repeating: 0, count: resultCount)
        var carry: UInt128 = 0

        for index in 0 ..< resultCount {
            let left = index < words.count ? UInt128(words[index]) : 0
            let right = index < other.words.count ? UInt128(other.words[index]) : 0
            let sum = left + right + carry
            result[index] = UInt64(truncatingIfNeeded: sum)
            carry = sum >> UInt64.bitWidth
        }
        if carry != 0 {
            result.append(UInt64(carry))
        }
        return Self(words: result)
    }

    internal func subtracting(_ other: Self) -> Self {
        precondition(self >= other)
        var result = words
        var borrow: UInt64 = 0

        for index in result.indices {
            let right = index < other.words.count ? other.words[index] : 0
            let first = result[index].subtractingReportingOverflow(right)
            let second = first.partialValue.subtractingReportingOverflow(borrow)
            result[index] = second.partialValue
            borrow = first.overflow || second.overflow ? 1 : 0
        }
        precondition(borrow == 0)
        return Self(words: result)
    }

    internal func shiftedRightOneBit() -> Self {
        guard !words.isEmpty else { return .zero }
        var result = words
        var carry: UInt64 = 0

        for index in result.indices.reversed() {
            let nextCarry = result[index] & 1
            result[index] = (result[index] >> 1) | (carry << (UInt64.bitWidth - 1))
            carry = nextCarry
        }
        return Self(words: result)
    }

    internal func multipliedModulo(_ other: Self, modulus: Self) -> Self {
        precondition(!modulus.isZero)
        precondition(self < modulus)
        precondition(other < modulus)

        var result = Self.zero
        var addend = self
        // Each sum is below twice the modulus. Keep room for its carry
        // in both local buffers, even when reduction trims leading words.
        let capacity = modulus.words.count + 1
        result.words.reserveCapacity(capacity)
        addend.words.reserveCapacity(capacity)
        for bitIndex in 0 ..< other.bitCount {
            if other.isBitSet(at: bitIndex) {
                result.addInPlace(addend)
                result.reduceSumInPlace(modulus)
            }
            addend.shiftLeftOneBitInPlace()
            addend.reduceSumInPlace(modulus)
        }
        return result
    }

    internal func inverseModulo(_ modulus: Self) -> Self? {
        guard !isZero, self < modulus, !modulus.isZero, !modulus.isEven else {
            return nil
        }

        var leftValue = self
        var rightValue = modulus
        var leftCoefficient = Self.one
        var rightCoefficient = Self.zero

        while !leftValue.isOne && !rightValue.isOne {
            guard !leftValue.isZero, !rightValue.isZero else { return nil }

            while !leftValue.isZero && leftValue.isEven {
                leftValue.shiftRightOneBitInPlace()
                leftCoefficient.halveModuloInPlace(modulus)
            }
            while !rightValue.isZero && rightValue.isEven {
                rightValue.shiftRightOneBitInPlace()
                rightCoefficient.halveModuloInPlace(modulus)
            }

            guard !leftValue.isZero, !rightValue.isZero else { return nil }
            if leftValue >= rightValue {
                leftValue.subtractInPlace(rightValue)
                leftCoefficient.subtractModuloInPlace(rightCoefficient, modulus: modulus)
            } else {
                rightValue.subtractInPlace(leftValue)
                rightCoefficient.subtractModuloInPlace(leftCoefficient, modulus: modulus)
            }
        }

        return leftValue.isOne ? leftCoefficient : rightCoefficient
    }

    private mutating func reduceSumInPlace(_ modulus: Self) {
        if self >= modulus {
            subtractInPlace(modulus)
        }
    }

    private mutating func addInPlace(_ other: Self) {
        let resultCount = max(words.count, other.words.count)
        if words.count < resultCount {
            words.append(contentsOf: repeatElement(0, count: resultCount - words.count))
        }

        var carry: UInt128 = 0
        for index in 0 ..< resultCount {
            let right = index < other.words.count ? UInt128(other.words[index]) : 0
            let sum = UInt128(words[index]) + right + carry
            words[index] = UInt64(truncatingIfNeeded: sum)
            carry = sum >> UInt64.bitWidth
        }
        if carry != 0 {
            words.append(UInt64(carry))
        }
    }

    private mutating func subtractInPlace(_ other: Self) {
        precondition(self >= other)
        var borrow: UInt64 = 0
        for index in words.indices {
            let right = index < other.words.count ? other.words[index] : 0
            let first = words[index].subtractingReportingOverflow(right)
            let second = first.partialValue.subtractingReportingOverflow(borrow)
            words[index] = second.partialValue
            borrow = first.overflow || second.overflow ? 1 : 0
        }
        precondition(borrow == 0)
        while words.last == 0 {
            words.removeLast()
        }
    }

    // Adding a value to itself with addInPlace would share its word buffer
    // with the argument and trigger a copy on every doubling.
    private mutating func shiftLeftOneBitInPlace() {
        var carry: UInt64 = 0
        for index in words.indices {
            let word = words[index]
            words[index] = (word << 1) | carry
            carry = word >> (UInt64.bitWidth - 1)
        }
        if carry != 0 {
            words.append(carry)
        }
    }

    private mutating func shiftRightOneBitInPlace() {
        var carry: UInt64 = 0
        for index in words.indices.reversed() {
            let nextCarry = words[index] & 1
            words[index] = (words[index] >> 1) | (carry << (UInt64.bitWidth - 1))
            carry = nextCarry
        }
        while words.last == 0 {
            words.removeLast()
        }
    }

    // Inverse coefficients stay in [0, modulus); only the request-local
    // value buffers change, while the binary GCD control flow stays intact.
    private mutating func subtractModuloInPlace(_ other: Self, modulus: Self) {
        if self < other {
            addInPlace(modulus)
        }
        subtractInPlace(other)
    }

    private mutating func halveModuloInPlace(_ modulus: Self) {
        if !isEven {
            addInPlace(modulus)
        }
        shiftRightOneBitInPlace()
    }

    private init(words: [UInt64]) {
        var normalizedWords = words
        while normalizedWords.last == 0 {
            normalizedWords.removeLast()
        }
        self.words = normalizedWords
    }
}
