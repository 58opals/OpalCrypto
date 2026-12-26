// HashBasedMessageAuthenticationCodeSecureHashAlgorithm512Model.swift

import Foundation
import CryptoKit

internal struct HashBasedMessageAuthenticationCodeSecureHashAlgorithm512Model {
    internal static func hash(_ data: Data, key: Data) -> Data {
        let hmac = HMAC<CryptoKit.SHA512>.authenticationCode(for: data, using: .init(data: key))
        return hmac.withUnsafeBytes { Data($0) }
    }
}
