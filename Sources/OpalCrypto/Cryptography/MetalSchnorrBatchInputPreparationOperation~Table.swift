// MetalSchnorrBatchInputPreparationOperation~Table.swift

extension MetalSchnorrBatchInputPreparationOperation {
    static func makeCachedKeyTableWords(
        verificationKeyModel: VerificationKeyModel
    ) -> [UInt32] {
        var words = sharedGeneratorTableWords
        words.reserveCapacity(cachedTableWordCount)
        appendOddMultipleTables(for: verificationKeyModel.affinePoint, to: &words)
        return words
    }

    static func makeSharedGeneratorTableWords() -> [UInt32] {
        var words: [UInt32] = []
        words.reserveCapacity(sharedGeneratorTableWordCount)
        appendOddMultipleTables(for: ScalarMultiplicationModel.generator, to: &words)
        return words
    }

    private static func appendOddMultipleTables(
        for basePoint: AffinePointModel,
        to words: inout [UInt32]
    ) {
        // P is already affine. Normalize only 3P through 63P, once for both tables.
        let doubledBase = JacobianPointModel(affine: basePoint).double()
        var accumulator = doubledBase.addAffine(basePoint)
        var multiples: [JacobianPointModel] = []
        multiples.reserveCapacity(cachedOddMultipleCount - 1)
        multiples.append(accumulator)
        for _ in 2..<cachedOddMultipleCount {
            accumulator = accumulator.add(doubledBase)
            multiples.append(accumulator)
        }
        let affineMultiples = JacobianPointModel.convertNonInfinityBatchToAffine(multiples)
        let start = words.count
        words.append(contentsOf: repeatElement(UInt32.zero, count: 2 * cachedOddMultipleCount * 16))
        for index in 0..<cachedOddMultipleCount {
            let point = index == 0 ? basePoint : affineMultiples[index - 1]
            writePoint(point, to: &words, startingAt: start + index * 16)
            writePoint(
                point.applyEndomorphism(),
                to: &words,
                startingAt: start + (cachedOddMultipleCount + index) * 16
            )
        }
    }

    static func writeVaryingKeyPoint(
        _ point: AffinePointModel,
        transformed: AffinePointModel,
        pointIndex: Int,
        recordIndex: Int,
        recordCount: Int,
        to words: inout [UInt32]
    ) {
        let start = pointIndex * 16 * recordCount + recordIndex
        writePoint(point, to: &words, startingAt: start, stride: recordCount)
        writePoint(
            transformed,
            to: &words,
            startingAt: start + varyingKeyOddMultipleCount * 16 * recordCount,
            stride: recordCount
        )
    }

    private static func writePoint(
        _ point: AffinePointModel,
        to words: inout [UInt32],
        startingAt start: Int,
        stride: Int = 1
    ) {
        writeLittleEndianWords(point.x, to: &words, startingAt: start, stride: stride)
        writeLittleEndianWords(point.y, to: &words, startingAt: start + 8 * stride, stride: stride)
    }
}
