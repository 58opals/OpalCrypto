// ScalarMultiplicationModel~GeneratorPrecompute.swift

import Foundation

extension ScalarMultiplicationModel {
    @usableFromInline static let generatorWindowedNonAdjacentFormWidth = 6
    @usableFromInline static let generatorWindowedNonAdjacentFormOddMultipleCount = 16
    @usableFromInline static let verificationKeyWindowedNonAdjacentFormWidth = 6
    @usableFromInline static let verificationKeyWindowedNonAdjacentFormOddMultipleCount = 16
    
    @usableFromInline static let generatorOddMultiplesAffine: InlineArray<16, AffinePointModel> = {
        makeGeneratorOddMultiplesAffineTable(for: generator)
    }()
    
    @usableFromInline static let generatorEndomorphismOddMultiplesAffine: InlineArray<16, AffinePointModel> = {
        endomorphismTable(for: generatorOddMultiplesAffine)
    }()

    // The endomorphism preserves addition. Transforming the normalized odd
    // multiples avoids a second sequence of additions and a batch inversion.
    static func endomorphismTable(
        for points: borrowing InlineArray<16, AffinePointModel>
    ) -> InlineArray<16, AffinePointModel> {
        var table = copy points
        for index in 0..<table.count {
            table[index] = points[index].applyEndomorphism()
        }
        return table
    }
    
    static func makeGeneratorOddMultiplesAffineTable(
        for basePoint: AffinePointModel
    ) -> InlineArray<16, AffinePointModel> {
        makeOddMultiplesAffineTable(
            for: basePoint,
            oddMultipleCount: generatorWindowedNonAdjacentFormOddMultipleCount
        )
    }

    static func makeVerificationKeyOddMultiplesAffineTable(
        for basePoint: AffinePointModel
    ) -> InlineArray<16, AffinePointModel> {
        makeOddMultiplesAffineTable(
            for: basePoint,
            oddMultipleCount: verificationKeyWindowedNonAdjacentFormOddMultipleCount
        )
    }

    private static func makeOddMultiplesAffineTable(
        for basePoint: AffinePointModel,
        oddMultipleCount: Int
    ) -> InlineArray<16, AffinePointModel> {
        var jacobianPoints: [JacobianPointModel] = .init()
        jacobianPoints.reserveCapacity(oddMultipleCount)
        
        let baseJacobian = JacobianPointModel(affine: basePoint)
        let doubleBase = baseJacobian.double()
        var accumulator = baseJacobian
        jacobianPoints.append(accumulator)
        for _ in 1..<oddMultipleCount {
            accumulator = accumulator.add(doubleBase)
            jacobianPoints.append(accumulator)
        }
        
        let affinePoints = JacobianPointModel.convertNonInfinityBatchToAffine(
            jacobianPoints
        )
        var affineTable: InlineArray<16, AffinePointModel> = .init(repeating: basePoint)
        for index in 0..<oddMultipleCount {
            affineTable[index] = affinePoints[index]
        }
        return affineTable
    }
}
