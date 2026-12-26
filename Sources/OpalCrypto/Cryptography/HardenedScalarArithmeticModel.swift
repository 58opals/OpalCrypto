// HardenedScalarArithmeticModel.swift

import Foundation

/// Fixed-schedule scalar arithmetic for operations that retain private-key
/// material behind an opaque capability.
enum HardenedScalarArithmeticModel {
    static func reduceData32BytesModuloCurveOrder(
        _ data: Data
    ) -> ScalarModel {
        precondition(data.count == 32)
        guard let value = try? Unsigned256BitIntegerModel(
            contiguousBytes32: data
        ) else {
            preconditionFailure("A 32-byte value must parse as UInt256.")
        }
        let subtraction = HardenedLimbArithmetic.subtract(
            value.limbs,
            StandardsForEfficientCryptography256k1CurveModel.Constant.n.limbs
        )
        let useReducedValue = subtraction.borrow ^ 1
        return ScalarModel(
            unchecked: Unsigned256BitIntegerModel(
                limbs: HardenedLimbArithmetic.select(
                    value.limbs,
                    subtraction.value,
                    bit: useReducedValue
                )
            )
        )
    }

    static func addModN(
        _ left: ScalarModel,
        _ right: ScalarModel
    ) -> ScalarModel {
        let addition = HardenedLimbArithmetic.add(left.limbs, right.limbs)
        let subtraction = HardenedLimbArithmetic.subtract(
            addition.value,
            StandardsForEfficientCryptography256k1CurveModel.Constant.n.limbs
        )
        let useReducedValue = addition.carry | (subtraction.borrow ^ 1)
        return ScalarModel(
            unchecked: Unsigned256BitIntegerModel(
                limbs: HardenedLimbArithmetic.select(
                    addition.value,
                    subtraction.value,
                    bit: useReducedValue
                )
            )
        )
    }

    static func multiplyModuloCurveOrder(
        _ left: ScalarModel,
        _ right: ScalarModel
    ) -> ScalarModel {
        var product = ScalarModel.zero
        var addend = left
        for bitIndex in 0..<256 {
            let sum = addModN(product, addend)
            let limbIndex = bitIndex / 64
            let limbBitIndex = bitIndex % 64
            let bit = (right.limbs[limbIndex] >> limbBitIndex) & 1
            product = select(product, sum, bit: bit)
            addend = addModN(addend, addend)
        }
        return product
    }

    static func negateModuloCurveOrder(
        _ scalar: ScalarModel
    ) -> ScalarModel {
        let negated = HardenedLimbArithmetic.subtract(
            StandardsForEfficientCryptography256k1CurveModel.Constant.n.limbs,
            scalar.limbs
        ).value
        let combined =
            scalar.limbs[0]
            | scalar.limbs[1]
            | scalar.limbs[2]
            | scalar.limbs[3]
        let isNonzero = (combined | (UInt64.zero &- combined)) >> 63
        return ScalarModel(
            unchecked: Unsigned256BitIntegerModel(
                limbs: HardenedLimbArithmetic.select(
                    .init(repeating: 0),
                    negated,
                    bit: isNonzero
                )
            )
        )
    }

    private static func select(
        _ zeroValue: ScalarModel,
        _ oneValue: ScalarModel,
        bit: UInt64
    ) -> ScalarModel {
        ScalarModel(
            unchecked: Unsigned256BitIntegerModel(
                limbs: HardenedLimbArithmetic.select(
                    zeroValue.limbs,
                    oneValue.limbs,
                    bit: bit
                )
            )
        )
    }
}
