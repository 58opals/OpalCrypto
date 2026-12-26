// ScalarReductionModel.swift

enum ScalarReductionModel {
    // For B = 2^256 and the curve order n, c = B - n has only three
    // nonzero words. Each fold replaces H*B + L by H*c + L.
    private static let reductionConstant: InlineArray<4, UInt64> = [
        0x402da1732fc9bebf, 0x4551231950b75fc4, 1, 0
    ]

    static func reduce(_ value: Unsigned512BitIntegerModel) -> Unsigned256BitIntegerModel {
        // After the first fold H <= c. The second result is below B + c²,
        // and c < 2^129, so at most four remain above the low 256 bits.
        let words = fold(fold(value.limbs))
        let high = UInt128(words[4])

        // The last fold gives x < B + 4c < 2n. Add one extra c in the
        // same pass. The carry of x + c indicates whether x >= n.
        var result: InlineArray<4, UInt64> = .init(repeating: 0)
        var carry: UInt128 = 0
        for index in 0..<4 {
            let term = (high &+ 1) &* UInt128(reductionConstant[index])
            let sum = term &+ UInt128(words[index]) &+ carry
            result[index] = UInt64(truncatingIfNeeded: sum)
            carry = sum >> 64
        }

        // If x was already canonical, undo only the extra c.
        let mask = UInt64(truncatingIfNeeded: carry) &- 1
        var borrow: UInt128 = 0
        for index in 0..<4 {
            let correction = UInt128(reductionConstant[index] & mask)
            let difference = UInt128(result[index]) &- correction &- borrow
            result[index] = UInt64(truncatingIfNeeded: difference)
            borrow = difference >> 127
        }
        return Unsigned256BitIntegerModel(limbs: result)
    }

    @inline(__always)
    private static func fold(_ words: InlineArray<8, UInt64>) -> InlineArray<8, UInt64> {
        var result: InlineArray<8, UInt64> = [
            words[0], words[1], words[2], words[3], 0, 0, 0, 0
        ]
        for row in 0..<3 {
            let factor = UInt128(reductionConstant[row])
            var carry: UInt128 = 0
            for column in 0..<4 {
                let index = row + column
                // Each product plus the accumulated word and carry fits in UInt128.
                let product = factor &* UInt128(words[column + 4])
                let sum = product &+ UInt128(result[index]) &+ carry
                result[index] = UInt64(truncatingIfNeeded: sum)
                carry = sum >> 64
            }
            result[row + 4] = UInt64(truncatingIfNeeded: carry)
        }
        return result
    }
}
