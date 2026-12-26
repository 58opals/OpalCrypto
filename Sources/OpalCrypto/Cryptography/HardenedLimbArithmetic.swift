// HardenedLimbArithmetic.swift

/// Fixed-schedule word operations shared by the hardened field and scalar
/// paths. Neither path may branch on a carry or a value being selected.
enum HardenedLimbArithmetic {
    typealias Words = InlineArray<4, UInt64>

    @inline(__always)
    static func add(_ left: Words, _ right: Words) -> (value: Words, carry: UInt64) {
        var value: Words = .init(repeating: 0)
        var carry: UInt128 = 0
        for index in 0..<4 {
            let sum = UInt128(left[index]) &+ UInt128(right[index]) &+ carry
            value[index] = UInt64(truncatingIfNeeded: sum)
            carry = sum >> 64
        }
        return (value, UInt64(truncatingIfNeeded: carry))
    }

    @inline(__always)
    static func subtract(_ left: Words, _ right: Words) -> (value: Words, borrow: UInt64) {
        var value: Words = .init(repeating: 0)
        var borrow: UInt128 = 0
        for index in 0..<4 {
            // The exact difference is between -2^64 and 2^64 - 1. Only a
            // wrapped subtraction can set the high bit of the widened word.
            let difference = UInt128(left[index]) &- UInt128(right[index]) &- borrow
            value[index] = UInt64(truncatingIfNeeded: difference)
            borrow = difference >> 127
        }
        return (value, UInt64(truncatingIfNeeded: borrow))
    }

    @inline(__always)
    static func select(_ zero: Words, _ one: Words, bit: UInt64) -> Words {
        let mask = UInt64.zero &- (bit & 1)
        var selected: Words = .init(repeating: 0)
        for index in 0..<4 {
            selected[index] = (zero[index] & ~mask) | (one[index] & mask)
        }
        return selected
    }
}
