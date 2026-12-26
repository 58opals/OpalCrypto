// MetalSchnorrBatchInputPreparationOperation~VaryingKey.swift

import Foundation

extension MetalSchnorrBatchInputPreparationOperation {
    static func prepareVaryingKeyInput(
        signatures: [OpalCrypto.Signature.Schnorr],
        digests: [OpalCrypto.Signature.Digest],
        publicKeys: [OpalCrypto.Secp256k1.PublicKey],
        range: Range<Int>
    ) async throws -> MetalSchnorrVaryingKeyBatchInput {
        try await prepareVaryingKeyInput(
            signatures: signatures,
            digests: digests,
            verificationKeySource: .publicKeys(publicKeys),
            range: range
        )
    }

    static func prepareVaryingKeyInput(
        signatures: [OpalCrypto.Signature.Schnorr],
        digests: [OpalCrypto.Signature.Digest],
        verificationKeySource: MetalSchnorrVerificationKeySource,
        range: Range<Int>
    ) async throws -> MetalSchnorrVaryingKeyBatchInput {
        try validateRange(
            range,
            signatureCount: signatures.count,
            digestCount: digests.count,
            publicKeyCount: verificationKeySource.count
        )
        try Task.checkCancellation()
        guard !range.isEmpty else {
            return try MetalSchnorrVaryingKeyBatchInput(
                recordCount: 0,
                signatureXWords: [],
                packedDigits: [],
                sharedGeneratorTableWords: sharedGeneratorTableWords,
                varyingVerificationKeyTableWords: []
            )
        }

        let localRanges = taskRanges(recordCount: range.count)
        let preparedRecords = try await withThrowingTaskGroup(
            of: (Int, [UInt32], [Int8], [UInt32]).self
        ) { group in
            for localRange in localRanges {
                group.addTask {
                    try Task.checkCancellation()
                    let prepared = try prepareVaryingKeyRecords(
                        signatures: signatures,
                        digests: digests,
                        verificationKeySource: verificationKeySource,
                        inputOffset: range.lowerBound,
                        localRange: localRange
                    )
                    return (
                        localRange.lowerBound,
                        prepared.signatureXWords,
                        prepared.packedDigits,
                        prepared.tableWords
                    )
                }
            }

            var signatureXWords = Array(repeating: UInt32.zero, count: range.count * 8)
            var packedDigits = Array(repeating: Int8.zero, count: range.count * packedPlaneCount)
            var tableWords = Array(
                repeating: UInt32.zero,
                count: range.count * varyingKeyTableSlotCount
            )
            for try await (localStart, chunkWords, chunkDigits, chunkTableWords) in group {
                try Task.checkCancellation()
                let chunkCount = chunkWords.count / 8
                mergePreparedRecords(
                    localStart: localStart,
                    recordCount: range.count,
                    chunkWords: chunkWords,
                    chunkDigits: chunkDigits,
                    signatureXWords: &signatureXWords,
                    packedDigits: &packedDigits
                )
                for slotIndex in 0..<varyingKeyTableSlotCount {
                    let sourceStart = slotIndex * chunkCount
                    let destinationStart = slotIndex * range.count + localStart
                    for chunkIndex in 0..<chunkCount {
                        tableWords[destinationStart + chunkIndex]
                            = chunkTableWords[sourceStart + chunkIndex]
                    }
                }
            }
            return (signatureXWords, packedDigits, tableWords)
        }

        try Task.checkCancellation()
        return try MetalSchnorrVaryingKeyBatchInput(
            recordCount: range.count,
            signatureXWords: preparedRecords.0,
            packedDigits: preparedRecords.1,
            sharedGeneratorTableWords: sharedGeneratorTableWords,
            varyingVerificationKeyTableWords: preparedRecords.2
        )
    }

    static func prepareVaryingKeyRecords(
        signatures: [OpalCrypto.Signature.Schnorr],
        digests: [OpalCrypto.Signature.Digest],
        verificationKeySource: MetalSchnorrVerificationKeySource,
        inputOffset: Int,
        localRange: Range<Int>
    ) throws -> (signatureXWords: [UInt32], packedDigits: [Int8], tableWords: [UInt32]) {
        let recordCount = localRange.count
        var signatureXWords = Array(repeating: UInt32.zero, count: recordCount * 8)
        var packedDigits = Array(repeating: Int8.zero, count: recordCount * packedPlaneCount)
        var tableWords = Array(repeating: UInt32.zero, count: recordCount * varyingKeyTableSlotCount)
        var triples: [JacobianPointModel] = []
        switch verificationKeySource {
        case .prepared:
            break
        case .publicKeys, .rawRepresentations:
            triples.reserveCapacity(recordCount)
        }

        for localIndex in localRange {
            if localIndex.isMultiple(of: 128) {
                try Task.checkCancellation()
            }
            let inputIndex = inputOffset + localIndex
            let outputIndex = localIndex - localRange.lowerBound
            let signatureModel = signatures[inputIndex].signatureModel
            let signatureX = try FieldElementModel(data32: signatureModel.r)
            let signatureScalar = try ScalarModel(data32: signatureModel.s)
            let publicKey = try verificationKeySource.parsedPublicKeyModel(at: inputIndex)
            let challenge = try ChallengeHashModel.makeChallengeScalar(
                digest32: digests[inputIndex].rawRepresentation,
                r: signatureX,
                parsedPublicKeyModel: publicKey
            )
            writeLittleEndianWords(
                signatureX,
                to: &signatureXWords,
                startingAt: outputIndex * 8
            )
            writeScalarDigits(
                generatorScalar: signatureScalar,
                verificationKeyScalar: challenge.negateModN(),
                recordIndex: outputIndex,
                recordCount: recordCount,
                varyingKey: true,
                to: &packedDigits
            )
            if case .prepared(let keys) = verificationKeySource {
                let model = keys[inputIndex].verificationKeyModel
                for pointIndex in 0..<varyingKeyOddMultipleCount {
                    writeVaryingKeyPoint(
                        model.oddMultiplesAffine[pointIndex],
                        transformed: model.endomorphismOddMultiplesAffine[pointIndex],
                        pointIndex: pointIndex,
                        recordIndex: outputIndex,
                        recordCount: recordCount,
                        to: &tableWords
                    )
                }
            } else {
                // The width-3 key table needs only P and 3P. P is already affine.
                let point = publicKey.affinePoint
                writeVaryingKeyPoint(
                    point,
                    transformed: point.applyEndomorphism(),
                    pointIndex: 0,
                    recordIndex: outputIndex,
                    recordCount: recordCount,
                    to: &tableWords
                )
                triples.append(JacobianPointModel(affine: point).double().addAffine(point))
            }
        }

        try Task.checkCancellation()
        if case .prepared = verificationKeySource {
            return (signatureXWords, packedDigits, tableWords)
        }
        let affineTriples = JacobianPointModel.convertNonInfinityBatchToAffine(triples)
        guard affineTriples.count == recordCount else {
            throw MetalSchnorrBatchVerificationError.invalidInput
        }
        for (recordIndex, point) in affineTriples.enumerated() {
            if recordIndex.isMultiple(of: 128) {
                try Task.checkCancellation()
            }
            writeVaryingKeyPoint(
                point,
                transformed: point.applyEndomorphism(),
                pointIndex: 1,
                recordIndex: recordIndex,
                recordCount: recordCount,
                to: &tableWords
            )
        }
        return (signatureXWords, packedDigits, tableWords)
    }
}
