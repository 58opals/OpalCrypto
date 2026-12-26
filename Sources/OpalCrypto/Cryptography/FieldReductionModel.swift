// FieldReductionModel.swift

enum FieldReductionModel {
    @inlinable
    @inline(__always)
    static func reduce(_ value: Unsigned512BitIntegerModel) -> Unsigned256BitIntegerModel {
        // For B = 2^256 and p = B - c, an upper half contributes c times its value.
        // L + H*c < B*(c + 1), so the remaining carry is at most c.
        let c: UInt128 = (1 << 32) + 977
        var limbs: InlineArray<4, UInt64> = .init(repeating: 0)
        var carry: UInt128 = 0
        for index in 0..<4 {
            let sum = UInt128(value.limbs[index + 4]) &* c &+ UInt128(value.limbs[index]) &+ carry
            limbs[index] = UInt64(truncatingIfNeeded: sum)
            carry = sum >> 64
        }

        // Folding the carry gives x < B + c^2 < 2p. Add c in the same pass.
        // If x + c crosses B, its low half is already the canonical x - p.
        carry = (carry &+ 1) &* c
        for index in 0..<4 {
            let sum = UInt128(limbs[index]) &+ carry
            limbs[index] = UInt64(truncatingIfNeeded: sum)
            carry = sum >> 64
        }

        // Undo the extra c only when x < p. Each subtraction is between
        // 64-bit values, so bit 127 of the wrapping difference is the borrow.
        var correction = (carry &- 1) & c
        for index in 0..<4 {
            let difference = UInt128(limbs[index]) &- correction
            limbs[index] = UInt64(truncatingIfNeeded: difference)
            correction = difference >> 127
        }
        return Unsigned256BitIntegerModel(limbs: limbs)
    }
}
