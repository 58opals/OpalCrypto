// ExtendedKeyDerivationModel~PrivateChild.swift

import Foundation

extension ExtendedKeyDerivationModel {
    internal static func derivePrivateChild(
        from privateKeyPayload: ExtendedKeyPayloadModel,
        index: UInt32
    ) throws -> ExtendedKeyPayloadModel {
        guard privateKeyPayload.kind == .privateKey else {
            throw Error.invalidKeyKind
        }
        let parsedPrivateKeyModel: ParsedPrivateKeyModel
        do {
            parsedPrivateKeyModel = try ParsedPrivateKeyModel(
                privateKeyData32Bytes: privateKeyPayload.keyData
            )
        } catch {
            throw Error.invalidDerivedKey
        }
        return try derivePrivatePath(
            from: privateKeyPayload,
            parsedPrivateKeyModel: parsedPrivateKeyModel,
            indices: [index]
        ).payload
    }

    internal static func derivePrivatePath(
        from privateKeyPayload: ExtendedKeyPayloadModel,
        parsedPrivateKeyModel: ParsedPrivateKeyModel,
        indices: [UInt32]
    ) throws -> (
        payload: ExtendedKeyPayloadModel,
        parsedPrivateKeyModel: ParsedPrivateKeyModel
    ) {
        guard privateKeyPayload.kind == .privateKey else {
            throw Error.invalidKeyKind
        }
        guard let lastIndex = indices.last else {
            return (privateKeyPayload, parsedPrivateKeyModel)
        }

        var depth = privateKeyPayload.depth
        var chainCode = privateKeyPayload.chainCode
        var scalar = parsedPrivateKeyModel.scalar
        var parentPublicKey = parsedPrivateKeyModel.parsedPublicKeyModel
        for (position, index) in indices.enumerated() {
            guard depth < UInt8.max else {
                throw Error.depthOverflow
            }

            // Only the last child's fingerprint is observable. Earlier hardened
            // hops need no parent point because their HMAC uses private bytes.
            let hardened = isHardened(index)
            if position > 0 && (!hardened || position == indices.count - 1) {
                parentPublicKey = ParsedPrivateKeyModel(validatedPrivateKeyScalar: scalar)
                    .parsedPublicKeyModel
            }
            let digestInput: Data
            if hardened {
                digestInput = makeHardenedChildDigestInput(
                    parentPrivateKeyData32Bytes: position == 0 ? privateKeyPayload.keyData : scalar.data32Bytes,
                    index: index
                )
            } else {
                digestInput = makePublicChildDigestInput(
                    parentCompressedPublicKeyData: parentPublicKey.compressedPublicKeyData,
                    index: index
                )
            }

            let digest = HashBasedMessageAuthenticationCodeSecureHashAlgorithm512Model.hash(
                digestInput,
                key: chainCode
            )
            do {
                let tweak = try StandardsForEfficientCryptography256k1CurveModel.Operation
                    .parseTweakScalar(contiguousBytes32: digest.prefix(32), requireNonZero: false)
                scalar = HardenedScalarArithmeticModel.addModN(scalar, tweak)
            } catch {
                throw Error.invalidDerivedKey
            }
            guard !scalar.isZero else {
                throw Error.invalidDerivedKey
            }
            chainCode = Data(digest.suffix(32))
            depth += 1
        }

        let childPayload = ExtendedKeyPayloadModel.makeTrustedDerivedPrivateKey(
            depth: depth,
            parentFingerprintUInt32BigEndian: parentPublicKey.fingerprintUInt32BigEndian,
            childIndex: lastIndex,
            chainCode: chainCode,
            privateKeyData32Bytes: scalar.data32Bytes
        )
        return (childPayload, ParsedPrivateKeyModel(validatedPrivateKeyScalar: scalar))
    }
}
