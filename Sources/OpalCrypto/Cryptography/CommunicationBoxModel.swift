// CommunicationBoxModel.swift

import CommonCrypto
import Foundation

enum CommunicationBoxModel {
    static func encrypt(
        message: Data,
        recipientPublicKey: ParsedPublicKeyModel,
        paddedPlaintextLength: Int?,
        maximumCiphertextByteCount: Int
    ) throws -> OpalCrypto.Communication.Ciphertext {
        let byteCounts = try preflightCiphertextByteCount(
            messageByteCount: message.count,
            paddedPlaintextLength: paddedPlaintextLength,
            maximumCiphertextByteCount: maximumCiphertextByteCount
        )

        let ephemeralPrivateKey: ScalarModel
        do {
            ephemeralPrivateKey = try NonceGeneratorModel.makeSystemRandomScalar()
        } catch SchnorrSignatureModel.Error.randomGenerationFailed {
            throw Error.cryptographyFailure
        } catch {
            throw Error.invalidPrivateKey
        }

        let ephemeralPublicKey: ParsedPublicKeyModel
        do {
            ephemeralPublicKey = try StandardsForEfficientCryptography256k1CurveModel.Operation
                .deriveParsedPublicKey(fromPrivateKeyScalar: ephemeralPrivateKey)
        } catch {
            throw Error.cryptographyFailure
        }

        let symmetricKey = try deriveSharedSecret(
            privateKey: ephemeralPrivateKey,
            publicKey: recipientPublicKey.affinePoint
        )
        let plaintext = makePlaintext(
            message: message,
            resolvedPlaintextLength: byteCounts.plaintextByteCount
        )
        var envelope = try crypt(
            plaintext,
            key: symmetricKey,
            operation: CCOperation(kCCEncrypt),
            prefix: ephemeralPublicKey.compressedPublicKeyData
        )
        let authenticationCode = HashBasedMessageAuthenticationCodeSecureHashAlgorithm256Model
            .hash(envelope, key: symmetricKey)
            .prefix(16)
        envelope.append(authenticationCode)
        return OpalCrypto.Communication.Ciphertext(
            unchecked: envelope,
            ephemeralPublicKey: ephemeralPublicKey.affinePoint
        )
    }

    static func decrypt(
        _ ciphertext: OpalCrypto.Communication.Ciphertext,
        privateKey: OpalCrypto.Secp256k1.PrivateKey,
        maximumCiphertextByteCount: Int
    ) throws -> DecryptionResult {
        let ephemeralPublicKey = try ciphertext.validatedEphemeralPublicKey(
            maximumCiphertextByteCount: maximumCiphertextByteCount
        )
        let symmetricKey = try deriveSharedSecret(
            privateKey: privateKey.scalarModel,
            publicKey: ephemeralPublicKey
        )
        let message = try decryptValidatedCiphertext(
            ciphertext.rawRepresentation,
            symmetricKey: symmetricKey
        )
        return DecryptionResult(message: message, symmetricKey: symmetricKey)
    }

    static func decrypt(
        _ ciphertext: OpalCrypto.Communication.Ciphertext,
        symmetricKey: Data,
        maximumCiphertextByteCount: Int
    ) throws -> Data {
        _ = try ciphertext.validatedEphemeralPublicKey(
            maximumCiphertextByteCount: maximumCiphertextByteCount
        )
        guard symmetricKey.count == 32 else {
            throw Error.invalidSymmetricKeyLength(actual: symmetricKey.count)
        }

        return try decryptValidatedCiphertext(ciphertext.rawRepresentation, symmetricKey: symmetricKey)
    }

    private static func decryptValidatedCiphertext(
        _ ciphertext: Data,
        symmetricKey: Data
    ) throws -> Data {
        let authenticatedPayload = ciphertext.dropLast(16)
        let expectedAuthenticationCode = HashBasedMessageAuthenticationCodeSecureHashAlgorithm256Model
            .hash(authenticatedPayload, key: symmetricKey)
            .prefix(16)
        guard expectedAuthenticationCode.constantTimeEquals(ciphertext.suffix(16)) else {
            throw Error.invalidCiphertext
        }

        let plaintext = try crypt(
            authenticatedPayload.dropFirst(33),
            key: symmetricKey,
            operation: CCOperation(kCCDecrypt)
        )
        guard plaintext.count >= 4 else {
            throw Error.invalidCiphertext
        }

        guard let messageLength = Int(exactly: plaintext.uint32BigEndian(at: 0)),
              messageLength <= plaintext.count - 4 else {
            throw Error.invalidCiphertext
        }
        guard plaintext[(4 + messageLength)..<plaintext.endIndex].allSatisfy({ $0 == 0 }) else {
            throw Error.invalidCiphertext
        }
        return plaintext.dataSlice(in: 4..<(4 + messageLength))
    }
}
