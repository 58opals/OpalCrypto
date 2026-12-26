// AdvancedEncryptionStandard256GaloisCounterModeModel.swift

import CryptoKit
import Foundation

internal enum AdvancedEncryptionStandard256GaloisCounterModeModel {
    typealias SealedBox = AES.GCM.SealedBox

    static func seal(
        _ plaintext: Data,
        key: SymmetricKey,
        authenticatedData: Data,
        nonce: Data
    ) throws -> SealedBox {
        precondition(key.bitCount == OpalCrypto.AuthenticatedEncryption.AES256GCM.keyByteCount * 8)
        precondition(nonce.count == OpalCrypto.AuthenticatedEncryption.AES256GCM.nonceByteCount)

        do {
            return try AES.GCM.seal(
                plaintext,
                using: key,
                nonce: AES.GCM.Nonce(data: nonce),
                authenticating: authenticatedData
            )
        } catch {
            throw Error.sealingFailed
        }
    }

    static func parse(_ combinedRepresentation: Data) throws -> SealedBox {
        do {
            return try SealedBox(combined: combinedRepresentation)
        } catch {
            throw Error.invalidSealedBox
        }
    }

    static func open(
        _ sealedBox: SealedBox,
        key: SymmetricKey,
        authenticatedData: Data
    ) throws -> Data {
        precondition(key.bitCount == OpalCrypto.AuthenticatedEncryption.AES256GCM.keyByteCount * 8)

        do {
            return try AES.GCM.open(
                sealedBox,
                using: key,
                authenticating: authenticatedData
            )
        } catch {
            throw Error.authenticationFailed
        }
    }
}
