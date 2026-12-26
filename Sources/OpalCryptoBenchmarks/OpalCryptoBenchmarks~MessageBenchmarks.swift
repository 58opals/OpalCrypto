// OpalCryptoBenchmarks~MessageBenchmarks.swift

import Foundation
import OpalCrypto

extension OpalCryptoBenchmarks {
    private typealias AES256GCM = OpalCrypto.AuthenticatedEncryption.AES256GCM
    private typealias Communication = OpalCrypto.Communication
    private typealias NIP44 = OpalCrypto.Nostr.NIP44

    private static let nip44Peers = Result {
        let sender = try OpalCrypto.Secp256k1.PrivateKey.generate().makeSigningKey()
        let recipient = try OpalCrypto.Secp256k1.PrivateKey.generate().makeSigningKey()
        return (sender: sender, recipient: recipient.bip340VerificationKey)
    }

    private static func deriveConversationKey() throws -> NIP44.ConversationKey {
        let peers = try nip44Peers.get()
        return NIP44.deriveConversationKey(
            signingKey: peers.sender,
            publicKey: peers.recipient
        )
    }

    // Only the selected synchronous cases initialize these inputs, during warmup.
    // Encryption always requests a new nonce or ephemeral key from the facade.
    private final class MessageInputs {
        let text: String
        let bytes: Data
        let authenticatedData = Data("opalcrypto-benchmark-message".utf8)
        let maximumCiphertextByteCount: Int

        init(byteCount: Int) {
            text = String(repeating: "a", count: byteCount)
            bytes = Data(text.utf8)
            maximumCiphertextByteCount = byteCount + 128
        }

        lazy var aesKey = Result {
            try AES256GCM.Key(
                rawRepresentation: OpalCrypto.SecureRandom.makeBytes(count: AES256GCM.keyByteCount)
            )
        }
        lazy var combined = Result { try seal().combinedRepresentation }

        func seal() throws -> AES256GCM.SealedBox {
            try AES256GCM.seal(bytes, using: aesKey.get(), authenticating: authenticatedData)
        }

        lazy var recipient = Result { try OpalCrypto.Secp256k1.PrivateKey.generate() }
        lazy var recipientPublicKey = Result {
            try OpalCrypto.Secp256k1.derivePublicKey(from: recipient.get())
        }
        lazy var ciphertext = Result { try encryptEnvelope() }
        lazy var symmetricKey = Result { try decryptEnvelope().symmetricKey }

        func encryptEnvelope() throws -> Communication.Ciphertext {
            try Communication.encrypt(
                message: bytes,
                recipientPublicKey: recipientPublicKey.get(),
                maximumCiphertextByteCount: maximumCiphertextByteCount
            )
        }

        func decryptEnvelope() throws -> Communication.DecryptionResult {
            try Communication.decrypt(
                ciphertext.get(),
                privateKey: recipient.get(),
                maximumCiphertextByteCount: maximumCiphertextByteCount
            )
        }

        lazy var conversationKey = Result { try deriveConversationKey() }
        lazy var payload = Result { try encryptPayload() }

        func encryptPayload() throws -> NIP44.Payload {
            try NIP44.encrypt(
                text,
                conversationKey: conversationKey.get(),
                maximumPlaintextByteCount: bytes.count
            )
        }

        func importPayload() throws -> NIP44.Payload {
            let encoded = try payload.get().encodedRepresentation
            return try NIP44.Payload(
                encodedRepresentation: encoded,
                maximumEncodedPayloadByteCount: encoded.utf8.count
            )
        }

        func decryptPayload(_ payload: NIP44.Payload) throws -> String {
            try NIP44.decrypt(
                payload,
                conversationKey: conversationKey.get(),
                maximumPlaintextByteCount: bytes.count
            )
        }
    }

    static func messageBenchmarks() -> [BenchmarkCase] {
        [
            BenchmarkCase(
                name: "Message NIP-44 conversation key derivation",
                iterations: 31,
                suites: [.hot],
                operation: .sync { _ in
                    try deriveConversationKey().rawRepresentation.count
                }
            )
        ] + messageBenchmarks(byteCount: 256, iterations: 1_001)
            + messageBenchmarks(byteCount: 16_384, iterations: 101)
    }

    private static func messageBenchmarks(byteCount: Int, iterations: Int) -> [BenchmarkCase] {
        let inputs = MessageInputs(byteCount: byteCount)
        return [
            BenchmarkCase(
                name: "Message AES-256-GCM seal (\(byteCount) B)",
                iterations: iterations,
                suites: [.hot],
                operation: .sync { _ in
                    try inputs.seal().combinedRepresentation.count
                }
            ),
            BenchmarkCase(
                name: "Message AES-256-GCM import and open (\(byteCount) B)",
                iterations: iterations,
                suites: [.hot],
                operation: .sync { _ in
                    let combined = try inputs.combined.get()
                    let box = try AES256GCM.SealedBox(
                        combinedRepresentation: combined,
                        maximumCombinedByteCount: combined.count
                    )
                    return try AES256GCM.open(
                        box,
                        using: inputs.aesKey.get(),
                        authenticating: inputs.authenticatedData
                    ).count
                }
            ),
            BenchmarkCase(
                name: "Message Communication encrypt (\(byteCount) B)",
                iterations: 31,
                suites: [.hot],
                operation: .sync { _ in
                    try inputs.encryptEnvelope().rawRepresentation.count
                }
            ),
            BenchmarkCase(
                name: "Message Communication decrypt with private key (\(byteCount) B)",
                iterations: 31,
                suites: [.hot],
                operation: .sync { _ in
                    try inputs.decryptEnvelope().message.count
                }
            ),
            BenchmarkCase(
                name: "Message Communication import and decrypt with private key (\(byteCount) B)",
                iterations: 31,
                suites: [.hot],
                operation: .sync { _ in
                    let envelope = try Communication.Ciphertext(
                        rawRepresentation: inputs.ciphertext.get().rawRepresentation,
                        maximumCiphertextByteCount: inputs.maximumCiphertextByteCount
                    )
                    return try Communication.decrypt(
                        envelope,
                        privateKey: inputs.recipient.get(),
                        maximumCiphertextByteCount: inputs.maximumCiphertextByteCount
                    ).message.count
                }
            ),
            BenchmarkCase(
                name: "Message Communication decrypt with symmetric key (\(byteCount) B)",
                iterations: iterations,
                suites: [.hot],
                operation: .sync { _ in
                    try Communication.decrypt(
                        inputs.ciphertext.get(),
                        symmetricKey: inputs.symmetricKey.get(),
                        maximumCiphertextByteCount: inputs.maximumCiphertextByteCount
                    ).count
                }
            ),
            BenchmarkCase(
                name: "Message NIP-44 payload encrypt (\(byteCount) B)",
                iterations: iterations,
                suites: [.hot],
                operation: .sync { _ in
                    try inputs.encryptPayload().encodedRepresentation.utf8.count
                }
            ),
            BenchmarkCase(
                name: "Message NIP-44 payload import (\(byteCount) B)",
                iterations: iterations,
                suites: [.hot],
                operation: .sync { _ in
                    try inputs.importPayload().encodedRepresentation.utf8.count
                }
            ),
            BenchmarkCase(
                name: "Message NIP-44 payload decrypt (\(byteCount) B)",
                iterations: iterations,
                suites: [.hot],
                operation: .sync { _ in
                    try inputs.decryptPayload(inputs.payload.get()).utf8.count
                }
            ),
            BenchmarkCase(
                name: "Message NIP-44 payload import and decrypt (\(byteCount) B)",
                iterations: iterations,
                suites: [.hot],
                operation: .sync { _ in
                    try inputs.decryptPayload(inputs.importPayload()).utf8.count
                }
            )
        ]
    }
}
