// NostrImplementationPossibility44Model.swift

import Foundation

enum NostrImplementationPossibility44Model {
    static let version: UInt8 = 0x02
    static let nonceByteCount = 32
    static let authenticationCodeByteCount = 32
    static let minimumDecodedPayloadByteCount = 99
    static let minimumEncodedPayloadByteCount = 132
    static let standardMaximumPlaintextByteCount = Int(clamping: UInt32.max)

    static func deriveConversationKey(
        sharedPointXCoordinate: Data
    ) -> Data {
        HashBasedMessageAuthenticationCodeSecureHashAlgorithm256Model.hash(
            sharedPointXCoordinate,
            key: Data("nip44-v2".utf8)
        )
    }

    static func encrypt(
        plaintext: String,
        conversationKey: Data,
        nonce: Data,
        maximumPlaintextByteCount: Int
    ) throws -> String {
        var ciphertext = try pad(
            plaintext,
            maximumPlaintextByteCount: maximumPlaintextByteCount
        )
        let keys = deriveMessageKeys(
            conversationKey: conversationKey,
            nonce: nonce
        )
        ChaCha20Model.crypt(
            &ciphertext,
            key: keys.chachaKey,
            nonce: keys.chachaNonce
        )
        var payload = Data(
            capacity: 1 + nonceByteCount + ciphertext.count + authenticationCodeByteCount
        )
        payload.append(version)
        payload.append(nonce)
        payload.append(ciphertext)
        let authenticationCode = authenticationCode(
            for: payload.dropFirst(),
            key: keys.authenticationKey
        )
        payload.append(authenticationCode)
        return payload.base64EncodedString()
    }

    static func decrypt(
        validatedEncodedPayload: String,
        conversationKey: Data,
        maximumEncodedPayloadByteCount: Int,
        maximumPlaintextByteCount: Int
    ) throws -> String {
        try validateMaximumPlaintextByteCount(maximumPlaintextByteCount)
        // Payload either checked canonical base64 on import or was encoded
        // here. Its immutable string only needs decoding within the same bound.
        let wireBytes = try decodePayload(
            validatedEncodedPayload,
            maximumEncodedPayloadByteCount: maximumEncodedPayloadByteCount
        )
        let payload = try parsePayload(wireBytes)
        let maximumCiphertextByteCount = ciphertextByteCount(
            forPlaintextByteCount: maximumPlaintextByteCount
        )
        var paddedPlaintext = payload.ciphertext
        guard UInt64(paddedPlaintext.count) <= maximumCiphertextByteCount else {
            throw Error.invalidPayload
        }
        let keys = deriveMessageKeys(
            conversationKey: conversationKey,
            nonce: payload.nonce
        )
        let expectedAuthenticationCode = authenticationCode(
            for: payload.authenticatedData,
            key: keys.authenticationKey
        )
        guard expectedAuthenticationCode.constantTimeEquals(
            payload.authenticationCode
        ) else {
            throw Error.authenticationFailed
        }
        ChaCha20Model.crypt(
            &paddedPlaintext,
            key: keys.chachaKey,
            nonce: keys.chachaNonce
        )
        let plaintext = try unpad(
            paddedPlaintext,
            maximumPlaintextByteCount: maximumPlaintextByteCount
        )
        guard let decoded = String(data: plaintext, encoding: .utf8) else {
            throw Error.invalidUTF8
        }
        return decoded
    }
}
