// CommunicationBoxModel~Validation.swift

import Foundation

extension CommunicationBoxModel {
    static let ciphertextEnvelopeOverheadByteCount = 33 + 16
    static let minimumCiphertextLength = ciphertextEnvelopeOverheadByteCount + 16

    static func validateCiphertextEnvelope(
        _ ciphertext: Data,
        maximumCiphertextByteCount: Int
    ) throws -> AffinePointModel {
        try validateCiphertextByteCount(
            ciphertext.count,
            maximumCiphertextByteCount: maximumCiphertextByteCount
        )
        guard ciphertext.count >= minimumCiphertextLength else {
            throw Error.invalidCiphertext
        }

        let ephemeralPublicKey: AffinePointModel
        do {
            ephemeralPublicKey = try StandardsForEfficientCryptography256k1CurveModel.Operation
                .parsePublicKeyAffine(ciphertext.prefix(33))
        } catch {
            throw Error.invalidCiphertext
        }

        let payloadByteCount = ciphertext.count - ciphertextEnvelopeOverheadByteCount
        guard payloadByteCount.isMultiple(of: 16) else {
            throw Error.invalidCiphertext
        }
        return ephemeralPublicKey
    }

    static func validateCiphertextByteCount(
        _ ciphertextByteCount: Int,
        maximumCiphertextByteCount: Int
    ) throws {
        guard ciphertextByteCount <= maximumCiphertextByteCount else {
            throw Error.ciphertextByteCountExceedsMaximum(
                maximum: maximumCiphertextByteCount,
                actual: ciphertextByteCount
            )
        }
    }

    static func deriveSharedSecret(
        privateKey: ScalarModel,
        publicKey: AffinePointModel
    ) throws -> Data {
        do {
            return try StandardsForEfficientCryptography256k1CurveModel.Operation
                .deriveSharedSecret(
                    privateKeyScalar: privateKey,
                    publicKeyAffine: publicKey
                )
        } catch {
            throw Error.cryptographyFailure
        }
    }
}
