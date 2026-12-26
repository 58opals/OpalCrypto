// Unsigned256BitIntegerModel~Arithmetic.swift

import Foundation

extension Unsigned256BitIntegerModel {
    @inlinable
    internal func add(_ other: Unsigned256BitIntegerModel) -> (sum: Unsigned256BitIntegerModel, carry: Bool) {
        var result: InlineArray<4, UInt64> = .init(repeating: 0)
        var carry: UInt64 = 0
        for index in 0..<4 {
            var sum = limbs[index]
            var overflow = false
            (sum, overflow) = sum.addingReportingOverflow(other.limbs[index])
            var overflowCarry = false
            (sum, overflowCarry) = sum.addingReportingOverflow(carry)
            result[index] = sum
            carry = (overflow || overflowCarry) ? 1 : 0
        }
        return (Unsigned256BitIntegerModel(limbs: result), carry != 0)
    }

    @inlinable
    internal func subtract(_ other: Unsigned256BitIntegerModel) -> (difference: Unsigned256BitIntegerModel, borrow: Bool) {
        var result: InlineArray<4, UInt64> = .init(repeating: 0)
        var borrow: UInt64 = 0
        for index in 0..<4 {
            var difference = limbs[index]
            var overflow = false
            (difference, overflow) = difference.subtractingReportingOverflow(other.limbs[index])
            var overflowBorrow = false
            (difference, overflowBorrow) = difference.subtractingReportingOverflow(borrow)
            result[index] = difference
            borrow = (overflow || overflowBorrow) ? 1 : 0
        }
        return (Unsigned256BitIntegerModel(limbs: result), borrow != 0)
    }

    @inlinable
    @inline(__always)
    internal func multiplyFullWidth(by other: Unsigned256BitIntegerModel) -> Unsigned512BitIntegerModel {
        var result: InlineArray<8, UInt64> = .init(repeating: 0)
        for leftIndex in 0..<4 {
            let left = UInt128(limbs[leftIndex])
            var carry: UInt128 = 0
            for rightIndex in 0..<4 {
                let index = leftIndex + rightIndex
                // With M = 2^64 - 1, each sum is at most M*M + M + M = 2^128 - 1.
                let sum = left &* UInt128(other.limbs[rightIndex]) &+ UInt128(result[index]) &+ carry
                result[index] = UInt64(truncatingIfNeeded: sum)
                carry = sum >> 64
            }
            // Earlier rows have written only through leftIndex + 3.
            result[leftIndex + 4] = UInt64(truncatingIfNeeded: carry)
        }
        return Unsigned512BitIntegerModel(limbs: result)
    }

    @inlinable
    internal func squareFullWidth() -> Unsigned512BitIntegerModel {
        multiplyFullWidth(by: self)
    }
}
