// PublicAPISecp256k1Validator~BatchOrder.swift

import Foundation
import Testing
import OpalCrypto

extension PublicAPISecp256k1Validator {
    @Test("Uneven batches preserve every public key and shared secret in input order")
    func unevenBatchDerivationPreservesInputOrder() async throws {
        let privateKeys = try OpalCryptoTestSupport.makePrivateKeys(count: 257).map { seed in
            try OpalCrypto.Secp256k1.PrivateKey(
                rawRepresentation: OpalCrypto.Hashing.sha256(seed)
            )
        }
        let expectedPublicKeys = try privateKeys.map {
            try OpalCrypto.Secp256k1.derivePublicKey(from: $0)
        }
        let publicKeys = try await OpalCrypto.Secp256k1.derivePublicKeys(from: privateKeys)
        #expect(publicKeys == expectedPublicKeys)

        let scanKey = try OpalCrypto.Secp256k1.PrivateKey(
            rawRepresentation: Data(repeating: 0x5A, count: 32)
        )
        let expectedSecrets = try expectedPublicKeys.map {
            try OpalCrypto.Secp256k1.deriveSharedSecret(privateKey: scanKey, publicKey: $0)
        }
        let secrets = try await OpalCrypto.Secp256k1.deriveSharedSecrets(
            privateKey: scanKey,
            publicKeys: expectedPublicKeys
        )
        #expect(secrets == expectedSecrets)
    }
}
