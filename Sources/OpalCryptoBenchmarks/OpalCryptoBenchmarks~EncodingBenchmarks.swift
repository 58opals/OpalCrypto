// OpalCryptoBenchmarks~EncodingBenchmarks.swift

import Foundation
import OpalCrypto

extension OpalCryptoBenchmarks {
    private static let largePayload = Data((0..<4_096).map { UInt8(truncatingIfNeeded: $0 &* 17) })
    private static let largeBase32Payload = OpalCrypto.Encoding.encodeBase32(bytes: largePayload)

    static func encodingBenchmarks() -> [BenchmarkCase] {
        [
            BenchmarkCase(
                name: "Base58 encode",
                iterations: 500,
                suites: [.smoke, .hot],
                operation: .sync { context in
                    let encoded = OpalCrypto.Encoding.encodeBase58(context.basePayload)
                    return encoded.count ^ encoded.utf8.reduce(0) { $0 ^ Int($1) }
                }
            ),
            BenchmarkCase(
                name: "Base58 decode",
                iterations: 500,
                suites: [.hot],
                operation: .sync { context in
                    let decoded = OpalCrypto.Encoding.decodeBase58(
                        context.base58EncodedPayload,
                        maximumDecodedByteCount: context.basePayload.count
                    )!
                    return decoded.count ^ Int(decoded[0])
                }
            ),
            BenchmarkCase(
                name: "Base32 encode",
                iterations: 500,
                suites: [.hot],
                operation: .sync { context in
                    let encoded = try OpalCrypto.Encoding.encodeBase32Bytes(context.basePayload)
                    return encoded.count ^ encoded.utf8.reduce(0) { $0 ^ Int($1) }
                }
            ),
            BenchmarkCase(
                name: "Base32 decode",
                iterations: 500,
                suites: [.hot],
                operation: .sync { context in
                    let decoded = try OpalCrypto.Encoding.decodeBase32Bytes(
                        context.base32EncodedPayload,
                        maximumDecodedByteCount: context.basePayload.count
                    )
                    return decoded.count ^ Int(decoded[0])
                }
            ),
            BenchmarkCase(
                name: "Base32 encode (4096 bytes)",
                iterations: 8,
                suites: [.hot],
                operation: .sync { _ in
                    let encoded = OpalCrypto.Encoding.encodeBase32(bytes: largePayload)
                    return encoded.utf8.count ^ Int(encoded.utf8.last ?? 0)
                }
            ),
            BenchmarkCase(
                name: "Base32 decode (4096 bytes)",
                iterations: 8,
                suites: [.hot],
                operation: .sync { _ in
                    let decoded = try OpalCrypto.Encoding.decodeBase32Bytes(
                        largeBase32Payload,
                        maximumDecodedByteCount: largePayload.count
                    )
                    return decoded.count ^ Int(decoded.last ?? 0)
                }
            )
        ]
    }
}
