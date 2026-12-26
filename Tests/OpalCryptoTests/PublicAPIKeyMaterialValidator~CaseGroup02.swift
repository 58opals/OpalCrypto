// PublicAPIKeyMaterialValidator~CaseGroup02.swift

import Foundation
import Testing
@testable import OpalCrypto

extension PublicAPIKeyMaterialValidator {
    @Test("Mixed and hardened BIP-32 paths match individual steps, including final metadata")
    func deriveMixedAndHardenedPaths() throws {
        let root = try OpalCrypto.Key.ExtendedPrivate(rootPrivateKeyString)
        let paths: [[UInt32]] = [
            [],
            [0x8000_002c, 0x8000_0000, 0x8000_0000, 0, 1],
            [3, 0x8000_0001, 0x8000_0002, UInt32.max]
        ]
        for path in paths {
            let direct = try root.derived(indices: path)
            let stepped = try path.reduce(root) { try $0.derived(indices: [$1]) }
            #expect(direct.serialize() == stepped.serialize())
            #expect(direct.publicKey.serialize() == stepped.publicKey.serialize())
        }
    }

    @Test("Private paths enforce depth limits across hardened hops")
    func privatePathDepthLimit() throws {
        var payload = try Base58CheckCodec.decode(
            rootPrivateKeyString,
            minimumPayloadLength: 78,
            maximumPayloadLength: 78
        )
        payload[4] = 254
        let parent = try OpalCrypto.Key.ExtendedPrivate(Base58CheckCodec.encode(payload: payload))
        #expect(try parent.derived(indices: [0x8000_0000]).depth == 255)
        #expect(throws: OpalCrypto.Key.ExtendedPrivate.Error.depthOverflow) {
            _ = try parent.derived(indices: [0x8000_0000, 0x8000_0001])
        }
    }

    @Test("WIF rejects malformed compression markers before invalid key bytes")
    func wifRejectsMalformedKeysAndMarkers() {
        var payload = Data([0x80]) + Data(repeating: 0, count: 32)
        #expect(throws: OpalCrypto.Key.WIF.Error.invalidPrivateKey) {
            _ = try OpalCrypto.Key.WIF(Base58CheckCodec.encode(payload: payload))
        }
        payload.append(0x02)
        #expect(throws: OpalCrypto.Key.WIF.Error.invalidCompressionMarker(actual: 0x02)) {
            _ = try OpalCrypto.Key.WIF(Base58CheckCodec.encode(payload: payload))
        }
        payload[33] = 0x01
        #expect(throws: OpalCrypto.Key.WIF.Error.invalidPrivateKey) {
            _ = try OpalCrypto.Key.WIF(Base58CheckCodec.encode(payload: payload))
        }
    }

    @Test("Extended-key serialization preserves parent fingerprint and child index")
    func validateExtendedKeySerializationPreservesParentFingerprintAndChildIndex() throws {
        let rootKey = try OpalCrypto.Key.ExtendedPrivate.root(
            seed: OpalCrypto.Key.Seed(rawRepresentation: Data(hexadecimal: seedHex))
        )
        let hardenedChild = try rootKey.derived(indices: [0x8000_0000])
        let reparsedHardenedChild = try OpalCrypto.Key.ExtendedPrivate(
            hardenedChild.serialize()
        )
        let expectedRootFingerprint = Data(
            OpalCrypto.Hashing.hash160(rootKey.publicKey.publicKey.rawRepresentation).prefix(4)
        )

        #expect(hardenedChild.parentFingerprint.rawRepresentation == expectedRootFingerprint)
        #expect(hardenedChild.childIndex == 0x8000_0000)
        #expect(reparsedHardenedChild.parentFingerprint == hardenedChild.parentFingerprint)
        #expect(reparsedHardenedChild.childIndex == hardenedChild.childIndex)

        let publicGrandchild = try OpalCrypto.Key.ExtendedPublic(
            hardenedChildPublicKeyString
        ).derived(indices: [1])
        let reparsedPublicGrandchild = try OpalCrypto.Key.ExtendedPublic(
            publicGrandchild.serialize()
        )
        let expectedParentFingerprint = Data(
            OpalCrypto.Hashing.hash160(
                (try OpalCrypto.Key.ExtendedPublic(hardenedChildPublicKeyString)).publicKey.rawRepresentation
            ).prefix(4)
        )

        #expect(publicGrandchild.parentFingerprint.rawRepresentation == expectedParentFingerprint)
        #expect(publicGrandchild.childIndex == 1)
        #expect(reparsedPublicGrandchild.parentFingerprint == publicGrandchild.parentFingerprint)
        #expect(reparsedPublicGrandchild.childIndex == publicGrandchild.childIndex)
    }

    @Test("Extended public-key parsing rejects malformed keys and private versions")
    func rejectMalformedExtendedPublicKeys() throws {
        let privateKeyPayload = try ExtendedKeyPayloadModel(
            kind: .privateKey,
            depth: 0,
            parentFingerprintUInt32BigEndian: 0,
            childIndex: 0,
            chainCode: Data(repeating: 0x11, count: 32),
            keyData: Data(privateKeyBytes)
        )
        let malformedPublicPayload = ExtendedKeyPayloadModel.makeTrustedDerivedPublicKey(
            depth: 1,
            parentFingerprintUInt32BigEndian: 0x1234_5678,
            childIndex: 7,
            chainCode: Data(repeating: 0x22, count: 32),
            publicKeyData33Bytes: Data([0x02] + Array(repeating: 0x00, count: 32))
        )

        #expect(throws: OpalCrypto.Key.ExtendedPublic.Error.invalidPublicKey) {
            _ = try OpalCrypto.Key.ExtendedPublic(malformedPublicPayload.serialize())
        }
        #expect(throws: OpalCrypto.Key.ExtendedPublic.Error.invalidVersion(
            actual: ExtendedKeyPayloadModel.privateVersion
        )) {
            _ = try OpalCrypto.Key.ExtendedPublic(privateKeyPayload.serialize())
        }
    }

    @Test("Extended private-key parsing reports malformed private-key prefix as key material")
    func extendedPrivateKeyParsingReportsMalformedPrivateKeyPrefixAsKeyMaterial() throws {
        var payload = try Base58CheckCodec.decode(
            rootPrivateKeyString,
            minimumPayloadLength: 78,
            maximumPayloadLength: 78
        )
        payload[45] = 0x01
        let serialized = Base58CheckCodec.encode(payload: payload)

        do {
            _ = try OpalCrypto.Key.ExtendedPrivate(serialized)
            Issue.record("Expected invalid private-key error for malformed xprv prefix.")
        } catch let error as OpalCrypto.Key.ExtendedPrivate.Error {
            #expect(error == .invalidPrivateKey)
        } catch {
            Issue.record("Unexpected error type for malformed xprv prefix: \(error)")
        }
    }

    @Test("Extended public-key parsing validates root metadata before the compressed key")
    func extendedPublicMetadataPrecedesKeyValidation() throws {
        var payload = try Base58CheckCodec.decode(
            rootPublicKeyString,
            minimumPayloadLength: 78,
            maximumPayloadLength: 78
        )
        payload[45] = 0x04
        #expect(throws: OpalCrypto.Key.ExtendedPublic.Error.invalidPublicKeyPrefix(actual: 0x04)) {
            _ = try OpalCrypto.Key.ExtendedPublic(Base58CheckCodec.encode(payload: payload))
        }
        payload[5] = 0x01
        #expect(throws: OpalCrypto.Key.ExtendedPublic.Error.invalidDepthMetadata) {
            _ = try OpalCrypto.Key.ExtendedPublic(Base58CheckCodec.encode(payload: payload))
        }
    }

    @Test("Extended-key child-derivation wrappers reject the wrong payload kind early")
    func extendedKeyChildDerivationWrappersRejectTheWrongPayloadKindEarly() throws {
        let privateKeyPayload = try ExtendedKeyDerivationModel.makeRootPrivateKey(
            seed: Data(hexadecimal: seedHex)
        )
        let publicKeyPayload = try ExtendedKeyDerivationModel.makePublicKey(
            from: privateKeyPayload
        )

        do {
            _ = try ExtendedKeyDerivationModel.derivePrivateChild(
                from: publicKeyPayload,
                index: 1
            )
            Issue.record("Expected invalid key-kind error for public -> private derivation.")
        } catch let error as ExtendedKeyDerivationModel.Error {
            #expect(error == .invalidKeyKind)
        } catch {
            Issue.record("Unexpected error type for public -> private derivation: \(error)")
        }

        do {
            _ = try ExtendedKeyDerivationModel.derivePublicChild(
                from: privateKeyPayload,
                index: 1
            )
            Issue.record("Expected invalid key-kind error for private -> public derivation.")
        } catch let error as ExtendedKeyDerivationModel.Error {
            #expect(error == .invalidKeyKind)
        } catch {
            Issue.record("Unexpected error type for private -> public derivation: \(error)")
        }
    }
}
