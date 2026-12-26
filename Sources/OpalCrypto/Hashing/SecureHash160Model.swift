// SecureHash160Model.swift

import CryptoKit
import Foundation

internal struct SecureHash160Model {
    internal static func hash(_ data: Data) -> Data {
        RIPEMD160Model.hash(SHA256.hash(data: data))
    }
}
