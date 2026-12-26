// PerformanceOptimizationArithmeticValidator.swift

import Foundation
import Testing
@testable import OpalCrypto

@Suite("Performance optimization arithmetic validation")
struct PerformanceOptimizationArithmeticValidator {
    @Test(
        "Field square roots match binary exponentiation for residues and nonresidues",
        arguments: [
            "03", "04", "07",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2d",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e",
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        ]
    )
    func squareRootAndResidueMatchBinaryExponentiation(hex: String) throws {
        let padded = String(repeating: "0", count: 64 - hex.count) + hex
        let value = try FieldElementModel(data32: Data(hexadecimal: padded))
        let isResidue = value.pow(exponentBits: FieldPowModel.legendreExponentBits) == .one
        let expected = isResidue ? value.pow(exponentBits: FieldPowModel.squareRootExponentBits) : nil
        #expect(value.isQuadraticResidue == isResidue)
        #expect(value.sqrt() == expected)
    }

    @Test("Field residue predicate treats zero as a residue")
    func fieldResiduePredicateTreatsZeroAsAResidue() {
        #expect(FieldElementModel.zero.isQuadraticResidue)
        #expect(FieldElementModel.zero.sqrt() == .zero)
    }

    @Test("Specialized scalar inversion preserves the old exponentiation result")
    func specializedScalarInversionPreservesTheOldExponentiationResult() throws {
        let scalar = try ScalarModel(
            data32: OpalCryptoTestSupport.makePrivateKey(15),
            requireNonZero: true
        )

        #expect(try scalar.invert() == scalar.pow(exponentBits: ScalarPowModel.inversionExponentBits))
    }

    @Test("Every transformed odd multiple matches independent point addition", arguments: [1, 11])
    func transformedOddMultiplesMatchIndependentAddition(keyIndex: Int) throws {
        let key = try OpalCrypto.Secp256k1.derivePublicKey(
            from: OpalCryptoTestSupport.makeTypedPrivateKey(keyIndex)
        )
        let model = try VerificationKeyModel(publicKeyData: key.rawRepresentation)
        let transformed = model.affinePoint.applyEndomorphism()
        let step = JacobianPointModel(affine: transformed).double()
        var point = JacobianPointModel(affine: transformed)
        for index in 0..<model.endomorphismOddMultiplesAffine.count {
            let expected = try #require(point.convertToAffine())
            #expect(model.endomorphismOddMultiplesAffine[index] == expected)
            if keyIndex == 1 {
                #expect(ScalarMultiplicationModel.generatorEndomorphismOddMultiplesAffine[index] == expected)
            }
            point = point.add(step)
        }
    }

    @Test("Joint generator and cached-key multiplication matches separate multiplication")
    func jointGeneratorAndCachedKeyMultiplicationMatchesSeparateMultiplication() throws {
        let publicKey = try OpalCrypto.Secp256k1.derivePublicKey(
            from: OpalCryptoTestSupport.makeTypedPrivateKey(11)
        )
        let verificationKeyModel = try VerificationKeyModel(
            publicKeyData: publicKey.rawRepresentation
        )
        let generatorScalar = try StandardsForEfficientCryptography256k1CurveModel.Operation
            .parseTweakScalar(OpalCryptoTestSupport.makePrivateKey(13), requireNonZero: false)
        let verificationKeyScalar = try StandardsForEfficientCryptography256k1CurveModel.Operation
            .parseTweakScalar(OpalCryptoTestSupport.makePrivateKey(17), requireNonZero: false)

        let expectedPoint = ScalarMultiplicationModel.mulG(generatorScalar).add(
            ScalarMultiplicationModel.mulWithDoubleAndAddLadder(
                verificationKeyScalar,
                verificationKeyModel.affinePoint
            )
        )
        let actualPoint = ScalarMultiplicationModel.mulJointGeneratorAndVerificationKey(
            generatorScalar: generatorScalar,
            verificationKeyScalar: verificationKeyScalar,
            verificationKeyModel: verificationKeyModel
        )

        #expect(actualPoint.convertToAffine() == expectedPoint.convertToAffine())
    }

    @Test(
        "Fixed windowed non-adjacent form digits match the array algorithm",
        arguments: WindowedNonAdjacentFormCase.allCases
    )
    func fixedWindowedNonAdjacentFormDigitsMatchTheArrayAlgorithm(
        testCase: WindowedNonAdjacentFormCase
    ) throws {
        let scalar = try testCase.scalar()
        expectFixedDigitsMatchReference(scalar, width: 5)
        expectFixedDigitsMatchReference(scalar, width: 6)
    }

    private func expectFixedDigitsMatchReference(
        _ scalar: SignedScalar128Model,
        width: Int
    ) {
        let actual = SignedScalar128Model
            .makeWindowedNonAdjacentForm(scalar, width: width)
            .values
        #expect(actual == referenceWindowedNonAdjacentForm(scalar, width: width))
    }

    private func referenceWindowedNonAdjacentForm(
        _ scalar: SignedScalar128Model,
        width: Int
    ) -> [Int8] {
        guard !scalar.isZero else {
            return [0]
        }

        let windowMask = UInt64((1 << width) - 1)
        let windowHalf = Int64(1 << (width - 1))
        let windowFull = Int64(1 << width)

        var magnitude = scalar.magnitude
        var digits: [Int8] = .init()
        digits.reserveCapacity(130)

        while !magnitude.isZero {
            var digit: Int64 = 0
            if (magnitude.limbs[0] & 1) == 1 {
                let lowBits = Int64(magnitude.limbs[0] & windowMask)
                digit = lowBits
                if digit > windowHalf {
                    digit -= windowFull
                }
                if digit < 0 {
                    magnitude = magnitude.addWord(UInt64(-digit))
                } else {
                    magnitude = magnitude.subtractWord(UInt64(digit))
                }
            }

            digits.append(scalar.isNegative ? Int8(-digit) : Int8(digit))
            magnitude = magnitude.shiftRightOneBit()
        }

        return digits
    }

}
