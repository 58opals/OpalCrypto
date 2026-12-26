// MetalCachedKeyVerificationLayoutValidator.swift

import Foundation
import Testing
@testable import OpalCrypto

@Suite("Metal cached-key verification layout validation")
struct MetalCachedKeyVerificationLayoutValidator {
    @Test("Cached tables contain all odd multiples in Metal component order")
    func cachedTableWordsMatchRepeatedAddition() throws {
        let key = try OpalCryptoTestSupport.makeTypedPrivateKey(73).makeSigningKey().verificationKey
        let context = MetalSchnorrBatchInputPreparationOperation.makeCachedKeyContext(
            verificationKey: key
        )
        let generator = ScalarMultiplicationModel.generator
        let point = key.verificationKeyModel.affinePoint
        var multiples: [JacobianPointModel] = []
        for base in [generator, generator.applyEndomorphism(), point, point.applyEndomorphism()] {
            var accumulator = JacobianPointModel.infinity
            for multiplier in 1...63 {
                accumulator = accumulator.addAffine(base)
                if !multiplier.isMultiple(of: 2) {
                    multiples.append(accumulator)
                }
            }
        }

        var expectedWords: [UInt32] = []
        for multiple in JacobianPointModel.convertNonInfinityBatchToAffine(multiples) {
            for bytes in [multiple.x.data32Bytes, multiple.y.data32Bytes] {
                for offset in stride(from: 28, through: 0, by: -4) {
                    expectedWords.append(bytes.uint32BigEndian(at: offset))
                }
            }
        }
        #expect(context.tableWords == expectedWords)
    }

    @Test("Benchmark table bridge reuses production cached-key words")
    func reuseProductionCachedKeyWords() throws {
        let signingKey = try OpalCryptoTestSupport.makeTypedPrivateKey(73).makeSigningKey()
        let verificationKey = signingKey.verificationKey
        let context = MetalSchnorrBatchInputPreparationOperation.makeCachedKeyContext(
            verificationKey: verificationKey
        )
        let benchmarkTableWords = PerformanceBenchmarkOperations
            .makeMetalSchnorrVerificationTableWords(verificationKey: verificationKey)
        let sharedWordCount = MetalSchnorrBatchInputPreparationOperation
            .sharedGeneratorTableWordCount

        #expect(
            context.tableWords.count
                == MetalSchnorrBatchInputPreparationOperation.cachedTableWordCount
        )
        #expect(context.tableWords == benchmarkTableWords)
        #expect(
            Array(context.tableWords.prefix(sharedWordCount))
                == MetalSchnorrBatchInputPreparationOperation.sharedGeneratorTableWords
        )
    }
}
