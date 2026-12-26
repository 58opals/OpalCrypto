// CommunicationBoxModel~Cipher.swift

import CommonCrypto
import Foundation

extension CommunicationBoxModel {
    private static let initializationVector = Data(count: kCCBlockSizeAES128)

    static func crypt(
        _ input: Data,
        key: Data,
        operation: CCOperation,
        prefix: Data = Data()
    ) throws -> Data {
        guard key.count == kCCKeySizeAES256 else {
            throw Error.invalidSymmetricKeyLength(actual: key.count)
        }
        guard input.count.isMultiple(of: kCCBlockSizeAES128) else {
            throw Error.invalidCiphertext
        }

        // The caller preflights space for the envelope, including its 16-byte
        // tag. Write ciphertext directly after the public key to avoid shifting it.
        let outputCapacity = input.count + kCCBlockSizeAES128
        var output = Data(capacity: prefix.count + outputCapacity)
        output.append(prefix)
        output.count += outputCapacity
        var outputLength = 0

        // SAFETY: The nested closures keep every Data allocation alive for the
        // complete CCCrypt call. The key is exactly 32 bytes, the IV is exactly
        // one AES block, and output owns outputCapacity writable bytes after
        // the prefix. The operation uses no CommonCrypto padding. A nil
        // input base address is possible only for a zero-length input, whose
        // matching byte count makes it valid for CommonCrypto to ignore.
        let status = output.withUnsafeMutableBytes { outputBuffer in
            input.withUnsafeBytes { inputBuffer in
                key.withUnsafeBytes { keyBuffer in
                    initializationVector.withUnsafeBytes { ivBuffer in
                        CCCrypt(
                            operation,
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(0),
                            keyBuffer.baseAddress,
                            key.count,
                            ivBuffer.baseAddress,
                            inputBuffer.baseAddress,
                            input.count,
                            outputBuffer.baseAddress?.advanced(by: prefix.count),
                            outputCapacity,
                            &outputLength
                        )
                    }
                }
            }
        }

        guard status == kCCSuccess, outputLength == input.count else {
            throw Error.cryptographyFailure
        }
        output.count = prefix.count + outputLength
        return output
    }
}
