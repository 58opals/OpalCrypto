// OpalCryptoBenchmarks~PrimitiveBenchmarks.swift

import Foundation
import OpalCrypto

extension OpalCryptoBenchmarks {
    static func primitiveBenchmarks() -> [BenchmarkCase] {
        let key = Data(UInt8(0x80)...UInt8(0x9f))
        let salt = Data(UInt8(0xa0)...UInt8(0xbf))
        let information = Data("opalcrypto-benchmark-hkdf".utf8)
        let block = Data(repeating: 0x5a, count: 4_096)

        return [
            BenchmarkCase(
                name: "Hashing SHA-256 (64 bytes)",
                iterations: 1_000,
                suites: [.hot],
                operation: .sync { context in
                    let digest = OpalCrypto.Hashing.sha256(context.basePayload)
                    return digest.count ^ Int(digest[0])
                }
            ),
            BenchmarkCase(
                name: "Hashing SHA-256 (4096 bytes)",
                iterations: 500,
                suites: [.hot],
                operation: .sync { _ in
                    let digest = OpalCrypto.Hashing.sha256(block)
                    return digest.count ^ Int(digest[0])
                }
            ),
            BenchmarkCase(
                name: "Hashing Hash160 (compressed public key)",
                iterations: 1_000,
                suites: [.hot],
                operation: .sync { context in
                    let digest = OpalCrypto.Hashing.hash160(context.batch64PublicKeyData[0])
                    return digest.count ^ Int(digest[0])
                }
            ),
            BenchmarkCase(
                name: "Hashing Hash256 (64 bytes)",
                iterations: 1_000,
                suites: [.hot],
                operation: .sync { context in
                    let digest = OpalCrypto.Hashing.hash256(context.basePayload)
                    return digest.count ^ Int(digest[0])
                }
            ),
            BenchmarkCase(
                name: "Hashing HMAC-SHA-256 (64 bytes)",
                iterations: 1_000,
                suites: [.hot],
                operation: .sync { context in
                    OpalCrypto.Hashing.hmacSHA256(data: context.basePayload, key: key).count
                }
            ),
            BenchmarkCase(
                name: "Hashing HMAC-SHA-512 (64 bytes)",
                iterations: 1_000,
                suites: [.hot],
                operation: .sync { context in
                    OpalCrypto.Hashing.hmacSHA512(data: context.basePayload, key: key).count
                }
            ),
            BenchmarkCase(
                name: "HKDF-SHA-256 (64 bytes)",
                iterations: 500,
                suites: [.hot],
                operation: .sync { _ in
                    let derivedKey = try OpalCrypto.KeyDerivation.deriveHKDFSHA256Key(
                        inputKeyMaterial: key,
                        salt: salt,
                        information: information,
                        outputByteCount: 64
                    )
                    return derivedKey.rawRepresentation.count
                }
            ),
            BenchmarkCase(
                name: "SecureRandom makeBytes (32 bytes)",
                iterations: 2_000,
                suites: [.hot],
                operation: .sync { _ in
                    try OpalCrypto.SecureRandom.makeBytes(count: 32).count
                }
            ),
            BenchmarkCase(
                name: "Base32 five-bit decode and polymod",
                iterations: 500,
                suites: [.hot],
                operation: .sync { context in
                    let values = try OpalCrypto.Encoding.decodeBase32Values(
                        context.base32EncodedPayload
                    )
                    return Int(truncatingIfNeeded: OpalCrypto.Encoding.computePolymodChecksum(values))
                }
            )
        ] + numericBenchmarks()
    }

    private static func numericBenchmarks() -> [BenchmarkCase] {
        typealias UInt256 = OpalCrypto.Numeric.UInt256
        let bytes = Data(UInt8(0xc0)...UInt8(0xff))
        let factors: Result<(UInt256, UInt256), Swift.Error> = Result {
            let lhs = try UInt256(bigEndianRepresentation: bytes.prefix(32))
            let rhs = try UInt256(bigEndianRepresentation: bytes.suffix(32))
            return (lhs, rhs)
        }
        let dividend = OpalCrypto.Numeric.BigUnsignedInteger(bigEndianRepresentation: bytes)

        return [
            BenchmarkCase(
                name: "Numeric UInt256 full-width multiply",
                iterations: 20_000,
                suites: [.hot],
                operation: .sync { _ in
                    let (lhs, rhs) = try factors.get()
                    return lhs.multiplyFullWidth(by: rhs).isZero ? 0 : 1
                }
            ),
            BenchmarkCase(
                name: "Numeric UInt256 full-width square",
                iterations: 20_000,
                suites: [.hot],
                operation: .sync { _ in
                    let (value, _) = try factors.get()
                    return value.squareFullWidth().isZero ? 0 : 1
                }
            ),
            BenchmarkCase(
                name: "Numeric UInt512 byte round trip",
                iterations: 5_000,
                suites: [.hot],
                operation: .sync { _ in
                    let output = try OpalCrypto.Numeric.UInt512(data64Bytes: bytes).bytes64
                    return output.count ^ Int(output[0]) ^ Int(output[63])
                }
            ),
            BenchmarkCase(
                name: "Numeric BigUnsignedInteger byte round trip (64 bytes)",
                iterations: 500,
                suites: [.hot],
                operation: .sync { _ in
                    let value = OpalCrypto.Numeric.BigUnsignedInteger(bigEndianRepresentation: bytes)
                    let output = value.bigEndianRepresentation
                    return output.count ^ Int(output[0]) ^ Int(output[63])
                }
            ),
            BenchmarkCase(
                name: "Numeric BigUnsignedInteger repeated division by 58",
                iterations: 500,
                suites: [.hot],
                operation: .sync { _ in
                    var value = dividend
                    var checksum = 0
                    while !value.isZero {
                        checksum ^= Int(try value.divide(by: 58))
                    }
                    return checksum
                }
            )
        ]
    }
}
