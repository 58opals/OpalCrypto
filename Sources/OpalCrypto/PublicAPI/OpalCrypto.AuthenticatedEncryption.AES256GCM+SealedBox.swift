// OpalCrypto.AuthenticatedEncryption.AES256GCM+SealedBox.swift

import Foundation

extension OpalCrypto.AuthenticatedEncryption.AES256GCM {
    /// A 96-bit nonce followed by ciphertext and a 128-bit authentication tag.
    public struct SealedBox: Sendable, Equatable {
        internal let nativeBox: AdvancedEncryptionStandard256GaloisCounterModeModel.SealedBox

        /// The complete nonce-ciphertext-tag representation.
        public let combinedRepresentation: Data

        /// Validates and imports a combined AES-GCM representation.
        ///
        /// `maximumCombinedByteCount` is a caller-owned allocation boundary,
        /// not an AES-GCM protocol constant.
        public init(
            combinedRepresentation: Data,
            maximumCombinedByteCount: Int
        ) throws {
            guard maximumCombinedByteCount
                    >= OpalCrypto.AuthenticatedEncryption.AES256GCM.minimumCombinedByteCount else {
                throw Error.invalidMaximumCombinedByteCount(
                    minimum: OpalCrypto.AuthenticatedEncryption.AES256GCM.minimumCombinedByteCount,
                    actual: maximumCombinedByteCount
                )
            }
            guard combinedRepresentation.count <= maximumCombinedByteCount else {
                throw Error.combinedByteCountExceedsMaximum(
                    maximum: maximumCombinedByteCount,
                    actual: combinedRepresentation.count
                )
            }
            guard combinedRepresentation.count
                    >= OpalCrypto.AuthenticatedEncryption.AES256GCM.minimumCombinedByteCount else {
                throw Error.malformedSealedBox
            }
            let normalized = Data(combinedRepresentation)
            do {
                nativeBox = try AdvancedEncryptionStandard256GaloisCounterModeModel.parse(normalized)
            } catch {
                throw Error.malformedSealedBox
            }
            self.combinedRepresentation = normalized
        }

        internal init(
            sealedBox: AdvancedEncryptionStandard256GaloisCounterModeModel.SealedBox
        ) throws {
            guard let combined = sealedBox.combined else {
                throw Error.sealingFailed
            }
            nativeBox = sealedBox
            combinedRepresentation = Data(combined)
        }

        public static func == (lhs: Self, rhs: Self) -> Bool {
            lhs.combinedRepresentation == rhs.combinedRepresentation
        }
    }
}
