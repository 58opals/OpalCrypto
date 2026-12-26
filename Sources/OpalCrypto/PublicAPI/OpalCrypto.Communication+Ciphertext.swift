// OpalCrypto.Communication+Ciphertext.swift

import Foundation
import OpalDiagnostics

extension OpalCrypto.Communication {
    /// An authenticated communication ciphertext envelope.
    public struct Ciphertext: Sendable, Equatable {
        /// The complete serialized ciphertext envelope.
        public let rawRepresentation: Data

        // Only unchecked internal inputs lack a verified public key. Neither
        // this point nor the ciphertext records a caller's per-operation budget.
        private let ephemeralPublicKey: AffinePointModel?

        /// Validates and imports a serialized ciphertext envelope.
        ///
        /// - Throws: ``OpalCrypto/Communication/Error/ciphertextByteCountExceedsMaximum(maximum:actual:)`` before copying an envelope that exceeds `maximumCiphertextByteCount`, or ``OpalCrypto/Communication/Error/invalidCiphertext`` when the envelope is malformed.
        public init(
            rawRepresentation: Data,
            maximumCiphertextByteCount: Int
        ) throws {
            lazy var fields = [
                OpalDiagnostics.Field.operationField("ciphertext_parse"),
                OpalDiagnostics.Field.ciphertextLengthField(rawRepresentation.count),
                OpalDiagnostics.Field.publicField(
                    "minimum_ciphertext_byte_count",
                    CommunicationBoxModel.minimumCiphertextLength
                ),
                OpalDiagnostics.Field.publicField(
                    "maximum_ciphertext_byte_count",
                    maximumCiphertextByteCount
                )
            ]
            do {
                ephemeralPublicKey = try CommunicationBoxModel.validateCiphertextEnvelope(
                    rawRepresentation,
                    maximumCiphertextByteCount: maximumCiphertextByteCount
                )
            } catch let error as CommunicationBoxModel.Error {
                let mappedError = OpalCrypto.Communication.mapError(error)
                OpalCrypto.Communication.recordCommunicationFailed(
                    event: .communicationCiphertextParseFailed,
                    error: mappedError,
                    fields: fields
                )
                throw mappedError
            }
            self.rawRepresentation = Data(rawRepresentation)
            OpalCrypto.Communication.recordCommunication(
                event: .communicationCiphertextParseSucceeded,
                fields: fields
            )
        }

        internal init(
            unchecked rawRepresentation: Data,
            ephemeralPublicKey: AffinePointModel? = nil
        ) {
            self.rawRepresentation = Data(rawRepresentation)
            self.ephemeralPublicKey = ephemeralPublicKey
        }

        internal func validatedEphemeralPublicKey(
            maximumCiphertextByteCount: Int
        ) throws -> AffinePointModel {
            guard let ephemeralPublicKey else {
                return try CommunicationBoxModel.validateCiphertextEnvelope(
                    rawRepresentation,
                    maximumCiphertextByteCount: maximumCiphertextByteCount
                )
            }
            try CommunicationBoxModel.validateCiphertextByteCount(
                rawRepresentation.count,
                maximumCiphertextByteCount: maximumCiphertextByteCount
            )
            return ephemeralPublicKey
        }

        public static func == (lhs: Self, rhs: Self) -> Bool {
            lhs.rawRepresentation == rhs.rawRepresentation
        }
    }
}
