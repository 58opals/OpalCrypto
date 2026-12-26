// SecureHash256Model.swift

import CryptoKit
import Foundation

internal struct SecureHash256Model {
    internal static func hash(_ data: Data) -> Data {
        let firstHash = SHA256.hash(data: data)
        // Borrow the first digest directly for the second hash.
        let secondHash = firstHash.withUnsafeBytes { SHA256.hash(data: $0) }
        return secondHash.withUnsafeBytes { Data($0) }
    }
}
