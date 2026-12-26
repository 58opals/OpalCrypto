// FieldPowModel.swift

import Foundation

enum FieldPowModel {
    // Use the same fixed (p + 1) / 4 exponent as the packaged public verifier.
    // Each xK is value raised to 2^K - 1. The caller checks the final square.
    @inlinable
    static func squareRootCandidate(_ value: FieldElementModel) -> FieldElementModel {
        let x2 = value.square().mul(value)
        let x3 = x2.square().mul(value)
        let x6 = x3.square(3).mul(x3)
        let x9 = x6.square(3).mul(x3)
        let x11 = x9.square(2).mul(x2)
        let x22 = x11.square(11).mul(x11)
        let x44 = x22.square(22).mul(x22)
        let x88 = x44.square(44).mul(x44)
        let x176 = x88.square(88).mul(x88)
        let x220 = x176.square(44).mul(x44)
        let x223 = x220.square(3).mul(x3)
        return x223.square(23).mul(x22).square(6).mul(x2).square(2)
    }

    // Independent binary exponents for differential validation.
    static let squareRootExponentBits = makeExponentBits(
        from: Unsigned256BitIntegerModel(
            limbs: [
                0xffffffffbfffff0c,
                0xffffffffffffffff,
                0xffffffffffffffff,
                0x3fffffffffffffff
            ]
        )
    )
    static let legendreExponentBits = makeExponentBits(
        from: Unsigned256BitIntegerModel(
            limbs: [
                0xffffffff7ffffe17,
                0xffffffffffffffff,
                0xffffffffffffffff,
                0x7fffffffffffffff
            ]
        )
    )

    private static func makeExponentBits(from exponent: Unsigned256BitIntegerModel) -> [Bool] {
        guard let mostSignificantBit = exponent.mostSignificantBitIndex else {
            return [false]
        }
        return stride(from: mostSignificantBit, through: 0, by: -1).map { exponent.isBitSet(at: $0) }
    }
}
