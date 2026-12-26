// PublicAPICommunicationEnvelopeValidator.swift

import Foundation
import Testing
@testable import OpalCrypto

@Suite("Public API communication envelope validation")
struct PublicAPICommunicationEnvelopeValidator {
    @Test("Communication ciphertext and symmetric-key values validate their byte shapes")
    func communicationCiphertextAndSymmetricKeyValuesValidateTheirByteShapes() throws {
        do {
            _ = try OpalCrypto.Communication.Ciphertext(
                rawRepresentation: Data(),
                maximumCiphertextByteCount: 65
            )
            Issue.record("Expected invalid ciphertext error.")
        } catch let error as OpalCrypto.Communication.Error {
            #expect(error == .invalidCiphertext)
        } catch {
            Issue.record("Unexpected error type: \(error)")
        }

        do {
            _ = try OpalCrypto.Communication.Ciphertext(
                rawRepresentation: Data([0x04]) + Data(repeating: 0x01, count: 64),
                maximumCiphertextByteCount: 65
            )
            Issue.record("Expected invalid ciphertext error for malformed ephemeral public key.")
        } catch let error as OpalCrypto.Communication.Error {
            #expect(error == .invalidCiphertext)
        } catch {
            Issue.record("Unexpected error type: \(error)")
        }

        let privateKey = try OpalCrypto.Secp256k1.PrivateKey.generate()
        let publicKey = try OpalCrypto.Secp256k1.derivePublicKey(from: privateKey)
        let ciphertext = try OpalCrypto.Communication.encrypt(
            message: Data("shape".utf8),
            recipientPublicKey: publicKey,
            maximumCiphertextByteCount: 65
        )
        do {
            _ = try OpalCrypto.Communication.Ciphertext(
                rawRepresentation: ciphertext.rawRepresentation + Data([0x00]),
                maximumCiphertextByteCount: 66
            )
            Issue.record("Expected invalid ciphertext error for non-block-aligned payload.")
        } catch let error as OpalCrypto.Communication.Error {
            #expect(error == .invalidCiphertext)
        } catch {
            Issue.record("Unexpected error type: \(error)")
        }

        do {
            _ = try OpalCrypto.Communication.SymmetricKey(rawRepresentation: Data(repeating: 0x01, count: 31))
            Issue.record("Expected invalid symmetric-key length error.")
        } catch let error as OpalCrypto.Communication.Error {
            #expect(error == .invalidSymmetricKeyLength(expected: 32, actual: 31))
        } catch {
            Issue.record("Unexpected error type: \(error)")
        }
    }

    @Test("Communication encryption accepts an exact ciphertext byte-count boundary")
    func acceptCommunicationEncryptionAtExactCiphertextByteCountBoundary() throws {
        let privateKey = try OpalCrypto.Secp256k1.PrivateKey.generate()
        let publicKey = try OpalCrypto.Secp256k1.derivePublicKey(from: privateKey)

        let ciphertext = try OpalCrypto.Communication.encrypt(
            message: Data("exact".utf8),
            recipientPublicKey: publicKey,
            maximumCiphertextByteCount: 65
        )

        #expect(ciphertext.rawRepresentation.count == 65)
    }

    @Test(
        "Communication rejects envelopes over budget, including explicitly requested padding",
        arguments: [(nil as Int?, 65), (512, 561)]
    )
    func mapCommunicationEncryptionOverBudgetRequestsToPublicError(
        paddedLength: Int?,
        expectedByteCount: Int
    ) throws {
        let privateKey = try OpalCrypto.Secp256k1.PrivateKey.generate()
        let publicKey = try OpalCrypto.Secp256k1.derivePublicKey(from: privateKey)

        #expect(
            throws: OpalCrypto.Communication.Error
                .ciphertextByteCountExceedsMaximum(maximum: 64, actual: expectedByteCount)
        ) {
            _ = try OpalCrypto.Communication.encrypt(
                message: Data(),
                recipientPublicKey: publicKey,
                paddedPlaintextLength: paddedLength,
                maximumCiphertextByteCount: 64
            )
        }
    }

    @Test("Communication ciphertext preflight rejects overflowing envelope lengths")
    func rejectCommunicationCiphertextPreflightWithOverflowingEnvelopeLengths() {
        let blockAlignedPlaintextLength = Int.max - 15

        do {
            _ = try CommunicationBoxModel.preflightCiphertextByteCount(
                messageByteCount: 0,
                paddedPlaintextLength: blockAlignedPlaintextLength,
                maximumCiphertextByteCount: Int.max
            )
            Issue.record("Expected ciphertext byte-count overflow.")
        } catch let error as CommunicationBoxModel.Error {
            #expect(error == .ciphertextByteCountOverflow)
        } catch {
            Issue.record("Unexpected error type: \(error)")
        }
    }

    @Test("Communication plaintext length resolution rejects messages that overflow the 32-bit envelope length field")
    func communicationPlaintextLengthResolutionRejectsMessagesThatOverflowThe32BitEnvelopeLengthField() {
        guard let oversizedMessageLength = Int(exactly: UInt64(UInt32.max) + 1) else {
            // A 32-bit caller hits the platform limit before the wire limit.
            #expect(throws: CommunicationBoxModel.Error.ciphertextByteCountOverflow) {
                _ = try CommunicationBoxModel.resolvePlaintextLength(
                    messageByteCount: .max,
                    paddedPlaintextLength: nil
                )
            }
            return
        }

        do {
            _ = try CommunicationBoxModel.resolvePlaintextLength(
                messageByteCount: oversizedMessageLength,
                paddedPlaintextLength: nil
            )
            Issue.record("Expected oversized message-length rejection.")
        } catch let error as CommunicationBoxModel.Error {
            #expect(error == .messageTooLong(actual: oversizedMessageLength))
        } catch {
            Issue.record("Unexpected error type: \(error)")
        }
    }

    @Test("Communication plaintext length resolution rejects negative message lengths")
    func rejectCommunicationPlaintextLengthResolutionWithNegativeMessageLengths() {
        do {
            _ = try CommunicationBoxModel.resolvePlaintextLength(
                messageByteCount: -1,
                paddedPlaintextLength: nil
            )
            Issue.record("Expected negative message-length rejection.")
        } catch let error as CommunicationBoxModel.Error {
            #expect(error == .invalidMessageLength(actual: -1))
        } catch {
            Issue.record("Unexpected error type: \(error)")
        }
    }

    @Test("Communication plaintext length reports minimum violations before block alignment")
    func communicationPlaintextLengthReportsMinimumViolationsBeforeBlockAlignment() {
        do {
            _ = try CommunicationBoxModel.resolvePlaintextLength(
                messageByteCount: 4,
                paddedPlaintextLength: 5
            )
            Issue.record("Expected padded plaintext minimum-length rejection.")
        } catch let error as CommunicationBoxModel.Error {
            #expect(error == .invalidPaddedPlaintextLength(minimum: 8, actual: 5))
        } catch {
            Issue.record("Unexpected error type: \(error)")
        }
    }

    @Test("HMAC-SHA256 helper matches a stable vector")
    func hmacSha256HelperMatchesAStableVector() throws {
        let digest = OpalCrypto.Hashing.hmacSHA256(
            data: Data("The quick brown fox jumps over the lazy dog".utf8),
            key: Data("key".utf8)
        )
        let expectedDigest = try Data(
            hexadecimal: "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        )

        #expect(digest == expectedDigest)
    }
}
