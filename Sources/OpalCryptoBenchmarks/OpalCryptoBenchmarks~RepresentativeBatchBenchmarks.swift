// OpalCryptoBenchmarks~RepresentativeBatchBenchmarks.swift

import Foundation
import OpalCrypto

extension OpalCryptoBenchmarks {
    // Public deterministic inputs supplement the historical small-integer fixtures.
    // Generate and validate keys in warmup, outside the measured operations.
    private struct BatchInputs: Sendable {
        let privateKeys: [OpalCrypto.Secp256k1.PrivateKey]
        let publicKeys: [OpalCrypto.Secp256k1.PublicKey]

        init(count: Int) throws {
            privateKeys = try (0..<count).map { index in
                let bytes = OpalCrypto.Hashing.sha256(Data("opal-batch-\(index)".utf8))
                return try OpalCrypto.Secp256k1.PrivateKey(rawRepresentation: bytes)
            }
            publicKeys = try privateKeys.map { try OpalCrypto.Secp256k1.derivePublicKey(from: $0) }
        }
    }

    private static let smallBatch = Result { try BatchInputs(count: 64) }
    private static let unevenBatch = Result { try BatchInputs(count: 257) }
    private static let largeBatch = Result { try BatchInputs(count: 1_024) }

    static func representativeBatchBenchmarks() -> [BenchmarkCase] {
        [64, 257, 1_024].flatMap { count in
            let load: @Sendable () throws -> BatchInputs = {
                switch count {
                case 64: try smallBatch.get()
                case 257: try unevenBatch.get()
                default: try largeBatch.get()
                }
            }
            return [
                BenchmarkCase(
                    name: "Full-width batch public-key derivation (\(count))",
                    iterations: count <= 64 ? 8 : 3,
                    suites: [.hot],
                    operation: .asynchronous { _ in
                        let inputs = try load()
                        let keys = try await OpalCrypto.Secp256k1.derivePublicKeys(from: inputs.privateKeys)
                        return keys.count ^ Int(keys[0].rawRepresentation[1])
                    }
                ),
                BenchmarkCase(
                    name: "Full-width batch shared-secret derivation (\(count))",
                    iterations: count <= 64 ? 8 : 3,
                    suites: [.hot],
                    operation: .asynchronous { _ in
                        let inputs = try load()
                        let secrets = try await OpalCrypto.Secp256k1.deriveSharedSecrets(
                            privateKey: inputs.privateKeys[0],
                            publicKeys: inputs.publicKeys
                        )
                        return secrets.count ^ secrets[0].rawRepresentation.count
                    }
                )
            ]
        }
    }
}
