// OpalCryptoBenchmarks~KeyWorkflowBenchmarks.swift

import Foundation
import OpalCrypto

extension OpalCryptoBenchmarks {
    // The first unmeasured warmup prepares the public BIP-32 vector 1 inputs.
    private static let keyWorkflowInputs: Result<KeyWorkflowInputs, Swift.Error> = Result {
        try KeyWorkflowInputs()
    }

    private struct KeyWorkflowInputs: Sendable {
        let signingKey: OpalCrypto.Secp256k1.SigningKey
        let publicKey: OpalCrypto.Secp256k1.PublicKey
        let chainCode: OpalCrypto.Key.ChainCode
        let wif: OpalCrypto.Key.WIF
        let serializedWIF: String

        init() throws {
            let root = try OpalCrypto.Key.ExtendedPrivate.root(
                seed: OpalCrypto.Key.Seed(rawRepresentation: Data(UInt8(0)..<UInt8(16)))
            )
            signingKey = root.signingKey
            publicKey = signingKey.publicKey
            chainCode = root.chainCode
            wif = OpalCrypto.Key.WIF(privateKey: root.privateKey)
            serializedWIF = wif.serialize()
        }
    }

    // Use a fixed public test input for repeatable verification only.
    private static let bip340VerificationInputs: Result<(
        signature: OpalCrypto.Signature.BIP340,
        digest: OpalCrypto.Signature.Digest,
        verificationKey: OpalCrypto.Signature.BIP340.VerificationKey
    ), Swift.Error> = Result {
        let signingKey = try keyWorkflowInputs.get().signingKey
        let zeros = Data(repeating: 0, count: 32)
        let digest = try OpalCrypto.Signature.Digest(rawRepresentation: zeros)
        let signature = try signingKey.signBIP340(
            digest: digest,
            auxiliaryRandomness: .init(rawRepresentation: zeros)
        )
        return (signature, digest, signingKey.bip340VerificationKey)
    }

    private enum KeyWorkflowBenchmarkError: Swift.Error {
        case invalidWIF
        case signatureVerificationFailed
    }

    static func keyWorkflowBenchmarks() -> [BenchmarkCase] {
        [
            BenchmarkCase(
                name: "WIF parse (compressed)",
                iterations: 400,
                suites: [.hot],
                operation: .sync { _ in
                    let inputs = try keyWorkflowInputs.get()
                    let parsed = try OpalCrypto.Key.WIF(inputs.serializedWIF)
                    guard parsed == inputs.wif else {
                        throw KeyWorkflowBenchmarkError.invalidWIF
                    }
                    return parsed.isCompressed ? 1 : 0
                }
            ),
            BenchmarkCase(
                name: "WIF serialize (compressed)",
                iterations: 400,
                suites: [.hot],
                operation: .sync { _ in
                    let inputs = try keyWorkflowInputs.get()
                    let serialized = inputs.wif.serialize()
                    guard serialized == inputs.serializedWIF else {
                        throw KeyWorkflowBenchmarkError.invalidWIF
                    }
                    return serialized.utf8.count
                }
            ),
            BenchmarkCase(
                name: "BIP32 signing child derivation (explicit chain code)",
                iterations: 200,
                suites: [.hot],
                operation: .sync { _ in
                    let inputs = try keyWorkflowInputs.get()
                    let child = try OpalCrypto.Key.deriveNonHardenedChildSigningKey(
                        from: inputs.signingKey,
                        chainCode: inputs.chainCode,
                        at: 1
                    )
                    return child.publicKey.rawRepresentation.count
                }
            ),
            BenchmarkCase(
                name: "BIP32 public child derivation (explicit chain code)",
                iterations: 200,
                suites: [.hot],
                operation: .sync { _ in
                    let inputs = try keyWorkflowInputs.get()
                    let child = try OpalCrypto.Key.deriveNonHardenedChildPublicKey(
                        from: inputs.publicKey,
                        chainCode: inputs.chainCode,
                        at: 1
                    )
                    return child.rawRepresentation.count
                }
            ),
            BenchmarkCase(
                name: "Single shared-point X coordinate (signing key)",
                iterations: 100,
                suites: [.hot],
                operation: .sync { context in
                    let inputs = try keyWorkflowInputs.get()
                    let coordinate = OpalCrypto.Secp256k1.deriveSharedPointXCoordinate(
                        signingKey: inputs.signingKey,
                        publicKey: context.rootExtendedPublic.publicKey
                    )
                    return coordinate.rawRepresentation.count
                }
            ),
            BenchmarkCase(
                name: "BIP340 sign (fresh auxiliary randomness)",
                iterations: 100,
                suites: [.hot],
                operation: .sync { context in
                    let inputs = try keyWorkflowInputs.get()
                    let signature = try inputs.signingKey.signBIP340(
                        digest: context.schnorrDigest,
                        auxiliaryRandomness: .init(
                            rawRepresentation: OpalCrypto.SecureRandom.makeBytes(count: 32)
                        )
                    )
                    return signature.rawRepresentation.count
                }
            ),
            BenchmarkCase(
                name: "BIP340 verify (cached x-only key)",
                iterations: 200,
                suites: [.hot],
                operation: .sync { _ in
                    let inputs = try bip340VerificationInputs.get()
                    guard inputs.signature.verify(
                        digest: inputs.digest,
                        verificationKey: inputs.verificationKey
                    ) else {
                        throw KeyWorkflowBenchmarkError.signatureVerificationFailed
                    }
                    return 1
                }
            ),
            BenchmarkCase(
                name: "BlindSignature Schnorr signing round trip",
                iterations: 32,
                suites: [.hot],
                operation: .asynchronous { context in
                    let inputs = try keyWorkflowInputs.get()
                    let signer = try OpalCrypto.BlindSignature.Signer()
                    let request = try OpalCrypto.BlindSignature.Request(
                        signerPublicKey: inputs.publicKey,
                        noncePoint: signer.noncePoint,
                        messageDigest: context.schnorrDigest
                    )
                    let response = try await signer.signOnce(
                        privateKey: inputs.wif.privateKey,
                        requestScalar: request.scalar
                    )
                    let signature = try request.finalize(responseScalar: response)
                    return signature.rawRepresentation.count
                }
            )
        ]
    }
}
