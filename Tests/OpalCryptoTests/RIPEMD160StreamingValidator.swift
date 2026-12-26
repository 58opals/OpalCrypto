// RIPEMD160StreamingValidator.swift

import Foundation
import Testing
@testable import OpalCrypto

@Suite("RIPEMD-160 streaming validation")
struct RIPEMD160StreamingValidator {
    // Independent digests from openssl dgst -ripemd160 over the byte sequence 0..<count.
    @Test("RIPEMD-160 preserves both padding blocks and exact block boundaries", arguments: [
        (0, "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
        (55, "3c86963b3ff646a65ae42996e9664c747cc7e5e6"),
        (56, "ebdd79cfd4fd9949ef8089673d2620427f487cfb"),
        (63, "6d31d3d634b4a7aa15914c239576eb1956f2d9a4"),
        (64, "2581f5e9f957b44b0fa24d31996de47409dd1e0f"),
        (65, "109949b95341eeea7365e8ac4d0d3883d98f709a")
    ])
    func paddingBoundaries(count: Int, expected: String) throws {
        let message = Data((0..<count).map(UInt8.init))
        #expect(RIPEMD160Model.hash(message) == (try Data(hexadecimal: expected)))
    }

    @Test("Streaming updates preserve partial block contents across short chunks")
    func streamingUpdatesPreservePartialBlockContentsAcrossShortChunks() {
        let message = Data((0..<80).map(UInt8.init))
        let expectedDigest = RIPEMD160Model.hash(message)

        var streamingDigest = RIPEMD160Model()
        streamingDigest.update(data: Data(message.prefix(10)))
        streamingDigest.update(data: Data(message.dropFirst(10).prefix(20)))
        streamingDigest.update(data: Data(message.dropFirst(30)))

        #expect(streamingDigest.finalize() == expectedDigest)
    }
}
