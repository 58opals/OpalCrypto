// PublicAPIHashingEncodingValidator~Contract.swift

import Foundation
import Testing
import OpalCrypto

extension PublicAPIHashingEncodingValidator {
    @Test(
        "Base58 preserves leading zeroes, radix carries and the full alphabet",
        arguments: [
            ("", ""),
            ("000000", "111"),
            // 58^10 - 1 and 58^10 with two leading zero bytes on the latter.
            ("05fa8624c7fba3ff", "zzzzzzzzzz"),
            ("000005fa8624c7fba400", "1121111111111"),
            (
                "000111d38e5fc9071ffcd20b4a763cc9ae4f252bb4e48fd66a835e252ada93ff480d6dd43dc62a641155a5",
                "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
            )
        ]
    )
    func preserveBase58Representations(hexadecimal: String, text: String) throws {
        let bytes = try Data(hexadecimal: hexadecimal)
        #expect(OpalCrypto.Encoding.encodeBase58(bytes) == text)
        #expect(
            try OpalCrypto.Encoding.decodeBase58Validating(
                text,
                maximumDecodedByteCount: bytes.count
            ) == bytes
        )
    }

    @Test("Base58 reports the first failing prefix at the decoded byte limit")
    func reportFirstBase58PrefixFailure() {
        // After a zero byte, 7YXq9G and 7YXq9H represent 2^32 - 1 and 2^32.
        #expect(throws: OpalCrypto.Encoding.Base58DecodingError.invalidText) {
            _ = try OpalCrypto.Encoding.decodeBase58Validating(
                "17YXq9Gé",
                maximumDecodedByteCount: 5
            )
        }
        for text in ["17YXq9Hé", "1111110"] {
            #expect(
                throws: OpalCrypto.Encoding.Base58DecodingError
                    .decodedDataExceedsMaximumByteCount(maximum: 5)
            ) {
                _ = try OpalCrypto.Encoding.decodeBase58Validating(
                    text,
                    maximumDecodedByteCount: 5
                )
            }
        }
    }

    @Test("Base58 decoding exposes optional and validating failure contracts")
    func exposeOptionalAndValidatingBase58DecodeContracts() throws {
        let expectedBytes = Data([0x00, 0x01, 0x02])
        let encoded = OpalCrypto.Encoding.encodeBase58(expectedBytes)

        #expect(
            OpalCrypto.Encoding.decodeBase58IfValid(
                encoded,
                maximumDecodedByteCount: expectedBytes.count
            ) == expectedBytes
        )
        #expect(
            try OpalCrypto.Encoding.decodeBase58Validating(
                encoded,
                maximumDecodedByteCount: expectedBytes.count
            ) == expectedBytes
        )
        #expect(
            OpalCrypto.Encoding.decodeBase58IfValid(
                "0",
                maximumDecodedByteCount: expectedBytes.count
            ) == nil
        )
        #expect(throws: OpalCrypto.Encoding.Base58DecodingError.invalidText) {
            _ = try OpalCrypto.Encoding.decodeBase58Validating(
                "0",
                maximumDecodedByteCount: expectedBytes.count
            )
        }
    }

    @Test("Reject Base58 output beyond the caller-provided byte limit")
    func rejectBase58OutputBeyondCallerProvidedByteLimit() throws {
        let payload = Data([0x00, 0x01, 0x02])
        let encoded = OpalCrypto.Encoding.encodeBase58(payload)

        #expect(
            OpalCrypto.Encoding.decodeBase58IfValid(
                encoded,
                maximumDecodedByteCount: payload.count - 1
            ) == nil
        )
        #expect(
            throws: OpalCrypto.Encoding.Base58DecodingError
                .decodedDataExceedsMaximumByteCount(maximum: payload.count - 1)
        ) {
            _ = try OpalCrypto.Encoding.decodeBase58Validating(
                encoded,
                maximumDecodedByteCount: payload.count - 1
            )
        }
        #expect(
            throws: OpalCrypto.Encoding.Base58DecodingError
                .invalidMaximumDecodedByteCount(actual: -1)
        ) {
            _ = try OpalCrypto.Encoding.decodeBase58Validating(
                encoded,
                maximumDecodedByteCount: -1
            )
        }
    }

    @Test("Reject Base32 byte output beyond the caller-provided byte limit")
    func rejectBase32ByteOutputBeyondCallerProvidedByteLimit() {
        #expect(
            throws: OpalCrypto.Encoding.Error
                .decodedDataExceedsMaximumByteCount(maximum: 2)
        ) {
            _ = try OpalCrypto.Encoding.decodeBase32Bytes(
                "qqp",
                maximumDecodedByteCount: 2
            )
        }
        #expect(
            throws: OpalCrypto.Encoding.Error.invalidMaximumDecodedByteCount(actual: -1)
        ) {
            _ = try OpalCrypto.Encoding.decodeBase32Bytes(
                "q",
                maximumDecodedByteCount: -1
            )
        }
    }

    @Test("Base32 encoding offers nonthrowing byte and typed-value operations")
    func offerNonthrowingBase32EncodingOperations() throws {
        let bytes = Data([0x00, 0x10, 0xFF])
        let values = try OpalCrypto.Encoding.FiveBitValues(
            rawRepresentation: Data([0, 1, 30, 31])
        )

        #expect(OpalCrypto.Encoding.encodeBase32(bytes: bytes) == "qy8l")
        #expect(OpalCrypto.Encoding.encodeBase32(values: values) == "qp7l")
        #expect(try OpalCrypto.Encoding.decodeBase32Values("qp7l") == values)
        #expect(
            try OpalCrypto.Encoding.encodeBase32Bytes(bytes)
                == OpalCrypto.Encoding.encodeBase32(bytes: bytes)
        )
        #expect(
            try OpalCrypto.Encoding.encodeBase32Values(values)
                == OpalCrypto.Encoding.encodeBase32(values: values)
        )
    }
}
