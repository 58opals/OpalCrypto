// ExtendedKeyPayloadModel~Serialization.swift

import Foundation

extension ExtendedKeyPayloadModel {
    internal static func parse(
        _ serialized: String
    ) throws -> (payload: Self, publicPoint: AffinePointModel?) {
        let payload: Data
        do {
            payload = try Base58CheckCodec.decode(
                serialized,
                minimumPayloadLength: 78,
                maximumPayloadLength: 78
            )
        } catch let error as Base58CheckCodec.Error {
            switch error {
            case .invalidBase58:
                throw Error.invalidBase58
            case .invalidChecksum:
                throw Error.invalidChecksum
            case .invalidPayloadLength(let actual):
                throw Error.invalidPayloadLength(actual: actual)
            case .payloadLengthExceedsMaximum(let maximum):
                throw Error.payloadLengthExceedsMaximum(maximum: maximum)
            }
        }

        guard payload.count == 78 else {
            throw Error.invalidPayloadLength(actual: payload.count)
        }

        let version = payload.uint32BigEndian(at: 0)
        let depth = payload[4]
        let parentFingerprintUInt32BigEndian = payload.uint32BigEndian(at: 5)
        let childIndex = payload.uint32BigEndian(at: 9)
        let chainCode = payload.dataSlice(in: 13..<45)

        switch version {
        case Self.privateVersion:
            let prefix = payload[45]
            guard prefix == 0x00 else {
                throw Error.invalidPrivateKeyPrefix(actual: prefix)
            }
            let privatePayload = try Self(
                kind: .privateKey,
                depth: depth,
                parentFingerprintUInt32BigEndian: parentFingerprintUInt32BigEndian,
                childIndex: childIndex,
                chainCode: chainCode,
                keyData: payload.dataSlice(in: 46..<78)
            )
            return (privatePayload, nil)
        case Self.publicVersion:
            // Preserve metadata error precedence, then reuse the validated point
            // when the caller constructs an extended public key.
            try validateDepth(
                depth,
                parentFingerprint: parentFingerprintUInt32BigEndian,
                childIndex: childIndex
            )
            let keyData = payload.dataSlice(in: 45..<78)
            let point = try parseCompressedPoint(keyData)
            let publicPayload = try Self(
                kind: .publicKey,
                depth: depth,
                parentFingerprintUInt32BigEndian: parentFingerprintUInt32BigEndian,
                childIndex: childIndex,
                chainCode: chainCode,
                keyData: keyData,
                validationMode: .trusted
            )
            return (publicPayload, point)
        default:
            throw Error.invalidVersion(actual: version)
        }
    }

    internal func serialize() -> String {
        var payload = Data()
        payload.reserveCapacity(78)
        payload.appendUInt32BigEndian(kind == .privateKey ? Self.privateVersion : Self.publicVersion)
        payload.append(depth)
        payload.appendUInt32BigEndian(parentFingerprintUInt32BigEndian)
        payload.appendUInt32BigEndian(childIndex)
        payload.append(chainCode)
        switch kind {
        case .privateKey:
            payload.append(0x00)
            payload.append(keyData)
        case .publicKey:
            payload.append(keyData)
        }
        return Base58CheckCodec.encode(payload: payload)
    }
}
