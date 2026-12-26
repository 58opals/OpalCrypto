// StandardsForEfficientCryptography256k1CurveModel.Operation~BatchSharedSecretParallel.swift

import Foundation

extension StandardsForEfficientCryptography256k1CurveModel.Operation {
    static func deriveSharedSecretsInParallel(
        scalarPlan: SharedSecretScalarMultiplicationPlan,
        parsedPublicKeyModels: [ParsedPublicKeyModel],
        schedule: BatchDerivationSchedule
    ) async throws -> [Data] {
        try Task.checkCancellation()
        return try await withThrowingTaskGroup(of: (Int, [Data]).self) { group in
            for chunkIndex in 0..<schedule.taskCount {
                try Task.checkCancellation()
                let range = schedule.range(for: chunkIndex)

                group.addTask {
                    try Task.checkCancellation()
                    let sharedSecrets = try deriveSharedSecrets(
                        scalarPlan: scalarPlan,
                        parsedPublicKeyModels: parsedPublicKeyModels,
                        startIndex: range.lowerBound,
                        endIndex: range.upperBound
                    )
                    return (chunkIndex, sharedSecrets)
                }
            }

            var chunkResults = Array<[Data]?>(repeating: nil, count: schedule.taskCount)
            for try await (chunkIndex, sharedSecrets) in group {
                try Task.checkCancellation()
                chunkResults[chunkIndex] = sharedSecrets
            }

            try Task.checkCancellation()
            var sharedSecrets: [Data] = .init()
            sharedSecrets.reserveCapacity(parsedPublicKeyModels.count)
            for chunkResult in chunkResults {
                guard let chunkResult else {
                    throw Error.invalidDerivedPublicKey
                }
                sharedSecrets.append(contentsOf: chunkResult)
            }
            try Task.checkCancellation()
            return sharedSecrets
        }
    }

    static func deriveSharedSecretsInParallel(
        scalarPlan: SharedSecretScalarMultiplicationPlan,
        publicKeys: [OpalCrypto.Secp256k1.PublicKey],
        schedule: BatchDerivationSchedule
    ) async throws -> [Data] {
        try Task.checkCancellation()
        return try await withThrowingTaskGroup(of: (Int, [Data]).self) { group in
            for chunkIndex in 0..<schedule.taskCount {
                try Task.checkCancellation()
                let range = schedule.range(for: chunkIndex)

                group.addTask {
                    try Task.checkCancellation()
                    let sharedSecrets = try deriveSharedSecrets(
                        scalarPlan: scalarPlan,
                        publicKeys: publicKeys,
                        startIndex: range.lowerBound,
                        endIndex: range.upperBound
                    )
                    return (chunkIndex, sharedSecrets)
                }
            }

            var chunkResults = Array<[Data]?>(repeating: nil, count: schedule.taskCount)
            for try await (chunkIndex, sharedSecrets) in group {
                try Task.checkCancellation()
                chunkResults[chunkIndex] = sharedSecrets
            }

            try Task.checkCancellation()
            var sharedSecrets: [Data] = .init()
            sharedSecrets.reserveCapacity(publicKeys.count)
            for chunkResult in chunkResults {
                guard let chunkResult else {
                    throw Error.invalidDerivedPublicKey
                }
                sharedSecrets.append(contentsOf: chunkResult)
            }
            try Task.checkCancellation()
            return sharedSecrets
        }
    }
}
