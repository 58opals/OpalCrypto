// StandardsForEfficientCryptography256k1CurveModel.Operation~BatchSharedSecretExecution.swift

import Foundation

extension StandardsForEfficientCryptography256k1CurveModel.Operation {
    static let sharedSecretParsingCancellationCheckInterval = 32

    static func deriveSharedSecrets(
        scalarPlan: SharedSecretScalarMultiplicationPlan,
        parsedPublicKeyModels: [ParsedPublicKeyModel],
        executionMode: SharedSecretBatchDerivationExecutionMode
    ) async throws -> [Data] {
        try Task.checkCancellation()
        guard executionMode != .serial,
              let schedule = BatchDerivationSchedule(
                  totalCount: parsedPublicKeyModels.count,
                  forceParallel: executionMode == .parallel
              )
        else {
            return try deriveSharedSecrets(
                scalarPlan: scalarPlan,
                parsedPublicKeyModels: parsedPublicKeyModels,
                startIndex: 0,
                endIndex: parsedPublicKeyModels.count
            )
        }
        return try await deriveSharedSecretsInParallel(
            scalarPlan: scalarPlan,
            parsedPublicKeyModels: parsedPublicKeyModels,
            schedule: schedule
        )
    }

    static func deriveSharedSecrets(
        scalarPlan: SharedSecretScalarMultiplicationPlan,
        publicKeys: [OpalCrypto.Secp256k1.PublicKey],
        executionMode: SharedSecretBatchDerivationExecutionMode
    ) async throws -> [Data] {
        try Task.checkCancellation()
        guard executionMode != .serial,
              let schedule = BatchDerivationSchedule(
                  totalCount: publicKeys.count,
                  forceParallel: executionMode == .parallel
              )
        else {
            return try deriveSharedSecrets(
                scalarPlan: scalarPlan,
                publicKeys: publicKeys,
                startIndex: 0,
                endIndex: publicKeys.count
            )
        }
        return try await deriveSharedSecretsInParallel(
            scalarPlan: scalarPlan,
            publicKeys: publicKeys,
            schedule: schedule
        )
    }
}
