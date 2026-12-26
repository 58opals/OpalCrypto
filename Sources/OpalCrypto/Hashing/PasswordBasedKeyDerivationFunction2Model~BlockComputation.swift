// PasswordBasedKeyDerivationFunction2Model~BlockComputation.swift

import CryptoKit
import Foundation

extension PasswordBasedKeyDerivationFunction2Model {
    func computeBlock(blockNumber: Int) throws -> [UInt8] {
        // Copy the keyed state for each PRF invocation. The salt and block
        // number belong only to the first invocation of this block.
        let keyed = HMAC<SHA512>(key: symmetricKey)
        var first = keyed
        first.update(data: salt)
        withUnsafeBytes(of: UInt32(blockNumber).bigEndian) { first.update(data: $0) }

        var current = first.finalize()
        var result = current.withUnsafeBytes { Array($0) }
        for _ in 1..<iterationCount {
            try Task.checkCancellation()
            var round = keyed
            current.withUnsafeBytes { round.update(data: $0) }
            current = round.finalize()
            // SAFETY: Each synchronous borrow is the complete SHA-512 MAC.
            // The result has the same fixed length and no byte view escapes.
            current.withUnsafeBytes { bytes in
                for index in bytes.indices {
                    result[index] ^= bytes[index]
                }
            }
        }
        return result
    }
}
