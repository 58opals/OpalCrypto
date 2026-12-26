// SecureRandomByteGenerator.swift

import Foundation
import Security

internal enum SecureRandomByteGenerator {
    internal static func makeData(count: Int) throws -> Data {
        precondition(count >= 0)
        var data = Data(count: count)
        try data.withUnsafeMutableBytes(fill)
        return data
    }

    internal static func makeBytes(count: Int) throws -> [UInt8] {
        precondition(count >= 0)
        var bytes = [UInt8](repeating: 0, count: count)
        try bytes.withUnsafeMutableBytes(fill)
        return bytes
    }

    private static func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
        guard !buffer.isEmpty else { return }
        guard let baseAddress = buffer.baseAddress else {
            throw Error.failed(status: errSecAllocate)
        }
        // SAFETY: The caller lends the entire writable buffer for this synchronous
        // call. Security writes at most buffer.count bytes and retains no pointer.
        let status = SecRandomCopyBytes(kSecRandomDefault, buffer.count, baseAddress)
        guard status == errSecSuccess else {
            throw Error.failed(status: status)
        }
    }
}
