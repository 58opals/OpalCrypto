// HardenedFieldElementModel.swift

import Foundation

/// Field arithmetic for secret-scalar multiplication.
///
/// Every operation uses fixed loop bounds and mask-based selection. In
/// particular, reduction never exits early based on field values. Keep this
/// type separate from the general-purpose field model so a future
/// optimization cannot silently reintroduce variable-time arithmetic into the
/// hardened shared-point path.
struct HardenedFieldElementModel: Sendable {
    private static let reductionConstant: UInt64 = 0x0000_0001_0000_03D1

    private let limbs: InlineArray<4, UInt64>

    static let zero = HardenedFieldElementModel(limbs: .init(repeating: 0))
    static let one = HardenedFieldElementModel(limbs: [1, 0, 0, 0])
    static let twentyOne = HardenedFieldElementModel(
        limbs: [21, 0, 0, 0]
    )

    init(_ fieldElement: FieldElementModel) {
        limbs = fieldElement.value.limbs
    }

    private init(limbs: InlineArray<4, UInt64>) {
        self.limbs = limbs
    }

    var data32Bytes: Data {
        Unsigned256BitIntegerModel(limbs: limbs).data32Bytes
    }

    var fieldElementModel: FieldElementModel {
        FieldElementModel(
            unchecked: Unsigned256BitIntegerModel(limbs: limbs)
        )
    }

    var isZero: Bool {
        (limbs[0] | limbs[1] | limbs[2] | limbs[3]) == 0
    }

    func add(_ other: HardenedFieldElementModel) -> HardenedFieldElementModel {
        let addition = HardenedLimbArithmetic.add(limbs, other.limbs)
        let subtraction = HardenedLimbArithmetic.subtract(
            addition.value,
            StandardsForEfficientCryptography256k1CurveModel.Constant.p.limbs
        )
        let useReducedValue = addition.carry | (subtraction.borrow ^ 1)
        return Self.select(
            HardenedFieldElementModel(limbs: addition.value),
            HardenedFieldElementModel(limbs: subtraction.value),
            bit: useReducedValue
        )
    }

    func sub(_ other: HardenedFieldElementModel) -> HardenedFieldElementModel {
        let subtraction = HardenedLimbArithmetic.subtract(limbs, other.limbs)
        let corrected = HardenedLimbArithmetic.add(
            subtraction.value,
            StandardsForEfficientCryptography256k1CurveModel.Constant.p.limbs
        ).value
        return Self.select(
            HardenedFieldElementModel(limbs: subtraction.value),
            HardenedFieldElementModel(limbs: corrected),
            bit: subtraction.borrow
        )
    }

    func mul(_ other: HardenedFieldElementModel) -> HardenedFieldElementModel {
        let product = Self.multiplyFullWidth(limbs, other.limbs)
        let factor = UInt128(Self.reductionConstant)
        var folded: InlineArray<4, UInt64> = .init(repeating: 0)
        var carry: UInt128 = 0

        // Fold the four high words as a single row. At most one extra word
        // remains, bounded by the reduction constant (2^32 + 977).
        for index in 0..<4 {
            let sum = UInt128(product[index + 4]) &* factor &+ UInt128(product[index]) &+ carry
            folded[index] = UInt64(truncatingIfNeeded: sum)
            carry = sum >> 64
        }

        // The next fold adds at most factor², leaving a carry of at most
        // one. If it wraps, the low part is then below factor². Adding the
        // last factor always fits. Never stop early based on secret values.
        for _ in 0..<2 {
            carry &*= factor
            for index in 0..<4 {
                let sum = UInt128(folded[index]) &+ carry
                folded[index] = UInt64(truncatingIfNeeded: sum)
                carry = sum >> 64
            }
        }
        let subtraction = HardenedLimbArithmetic.subtract(
            folded,
            StandardsForEfficientCryptography256k1CurveModel.Constant.p.limbs
        )
        return Self.select(
            HardenedFieldElementModel(limbs: folded),
            HardenedFieldElementModel(limbs: subtraction.value),
            bit: subtraction.borrow ^ 1
        )
    }

    func square() -> HardenedFieldElementModel {
        mul(self)
    }

    func double() -> HardenedFieldElementModel {
        add(self)
    }

    func invert() -> HardenedFieldElementModel {
        let powerTwoToOneMinusOne = self
        let powerTwoToTwoMinusOne = powerTwoToOneMinusOne
            .square()
            .mul(powerTwoToOneMinusOne)
        let powerTwoToFourMinusOne = powerTwoToTwoMinusOne
            .square(2)
            .mul(powerTwoToTwoMinusOne)
        let powerTwoToSixMinusOne = powerTwoToFourMinusOne
            .square(2)
            .mul(powerTwoToTwoMinusOne)
        let powerTwoToEightMinusOne = powerTwoToFourMinusOne
            .square(4)
            .mul(powerTwoToFourMinusOne)
        let powerTwoToSixteenMinusOne = powerTwoToEightMinusOne
            .square(8)
            .mul(powerTwoToEightMinusOne)
        let powerTwoToThirtyTwoMinusOne = powerTwoToSixteenMinusOne
            .square(16)
            .mul(powerTwoToSixteenMinusOne)
        let powerTwoToSixtyFourMinusOne = powerTwoToThirtyTwoMinusOne
            .square(32)
            .mul(powerTwoToThirtyTwoMinusOne)
        let powerTwoToOneHundredTwentyEightMinusOne = powerTwoToSixtyFourMinusOne
            .square(64)
            .mul(powerTwoToSixtyFourMinusOne)
        let powerTwoToOneHundredNinetyTwoMinusOne =
            powerTwoToOneHundredTwentyEightMinusOne
                .square(64)
                .mul(powerTwoToSixtyFourMinusOne)
        let powerTwoToSevenMinusOne = powerTwoToSixMinusOne.square().mul(self)
        let powerTwoToFifteenMinusOne = powerTwoToEightMinusOne
            .square(7)
            .mul(powerTwoToSevenMinusOne)
        let powerTwoToThirtyOneMinusOne = powerTwoToSixteenMinusOne
            .square(15)
            .mul(powerTwoToFifteenMinusOne)
        let powerTwoToTwoHundredTwentyThreeMinusOne =
            powerTwoToOneHundredNinetyTwoMinusOne
                .square(31)
                .mul(powerTwoToThirtyOneMinusOne)
        let upperExponent = powerTwoToTwoHundredTwentyThreeMinusOne.square(33)

        let powerTwoToTwentyTwoMinusOne = powerTwoToSixteenMinusOne
            .square(6)
            .mul(powerTwoToSixMinusOne)
        var lowerExponent = powerTwoToTwentyTwoMinusOne.square(4)
        lowerExponent = lowerExponent.square().mul(self)
        lowerExponent = lowerExponent.square()
        lowerExponent = lowerExponent.square().mul(self)
        lowerExponent = lowerExponent.square().mul(self)
        lowerExponent = lowerExponent.square()
        lowerExponent = lowerExponent.square().mul(self)

        return upperExponent.mul(lowerExponent)
    }

    static func select(
        _ zeroValue: HardenedFieldElementModel,
        _ oneValue: HardenedFieldElementModel,
        bit: UInt64
    ) -> HardenedFieldElementModel {
        HardenedFieldElementModel(
            limbs: HardenedLimbArithmetic.select(zeroValue.limbs, oneValue.limbs, bit: bit)
        )
    }

    private func square(_ count: Int) -> HardenedFieldElementModel {
        var result = self
        for _ in 0..<count {
            result = result.square()
        }
        return result
    }

    @inline(__always)
    private static func multiplyFullWidth(
        _ left: InlineArray<4, UInt64>,
        _ right: InlineArray<4, UInt64>
    ) -> InlineArray<8, UInt64> {
        var result: InlineArray<8, UInt64> = .init(repeating: 0)
        // Preserve a fixed schedule separate from the general integer API.
        // A product plus an output word and a carry fits exactly in 128 bits.
        for row in 0..<4 {
            var carry: UInt128 = 0
            let multiplier = UInt128(left[row])
            for column in 0..<4 {
                let index = row + column
                let sum = multiplier &* UInt128(right[column]) &+ UInt128(result[index]) &+ carry
                result[index] = UInt64(truncatingIfNeeded: sum)
                carry = sum >> 64
            }
            result[row + 4] = UInt64(truncatingIfNeeded: carry)
        }
        return result
    }
}
