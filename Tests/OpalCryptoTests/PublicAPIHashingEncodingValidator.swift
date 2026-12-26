// PublicAPIHashingEncodingValidator.swift

import Foundation
import Testing
import OpalCrypto

@Suite("Public API hashing and encoding validation")
struct PublicAPIHashingEncodingValidator {
    private let hash160ShortPayloadExpectedValue = Data([
        0xA1, 0x0C, 0xE7, 0xD9, 0x53, 0x01, 0xB2, 0xFE, 0x80, 0x43,
        0x1D, 0xF4, 0xF9, 0xE3, 0xD5, 0xD9, 0x72, 0x57, 0x07, 0x6D
    ])

    @Test("Exercise hash, encoding, checksum, key-derivation, and numeric APIs")
    func exerciseHashEncodingKeyDerivationAndNumericAPIs() throws {
        let payloadData = Data("opal-api-facade".utf8)
        let secureHashAlgorithm256 = OpalCrypto.Hashing.sha256(payloadData)
        let secureHash256 = OpalCrypto.Hashing.hash256(payloadData)
        let hmacSecureHashAlgorithm512 = OpalCrypto.Hashing.hmacSHA512(
            data: payloadData,
            key: Data(repeating: 0x0B, count: 16)
        )

        #expect(secureHashAlgorithm256.count == 32)
        #expect(secureHash256.count == 32)
        #expect(hmacSecureHashAlgorithm512.count == 64)

        #expect(
            OpalCrypto.Encoding.computePolymodChecksum(
                try OpalCrypto.Encoding.FiveBitValues(rawRepresentation: Data([1, 2, 3, 4, 5]))
            ) != 0
        )

        let derivedKey = try OpalCrypto.KeyDerivation.derivePBKDF2Key(
            password: Data("password".utf8),
            salt: OpalCrypto.KeyDerivation.Salt(rawRepresentation: Data("salt".utf8)),
            iterationCount: 16,
            derivedKeyLength: 32,
            maximumWorkUnitCount: 16
        )
        #expect(derivedKey.rawRepresentation.count == 32)

        var largeUnsignedInteger = OpalCrypto.Numeric.BigUnsignedInteger(256)
        largeUnsignedInteger.multiply(by: 16)
        #expect(!largeUnsignedInteger.isZero)
        #expect(largeUnsignedInteger.serialize().count > 0)
        #expect(
            try !largeUnsignedInteger
                .shiftedLeft(byBytes: 1, maximumResultByteCount: 3)
                .isZero
        )

        let unsigned256 = try OpalCrypto.Numeric.UInt256(data32Bytes: Data(repeating: 0x01, count: 32))
        let unsigned512 = try OpalCrypto.Numeric.UInt512(data64Bytes: Data(repeating: 0x02, count: 64))
        let fullWidthProduct = unsigned256.multiplyFullWidth(by: unsigned256)

        #expect(unsigned256.bytes32.count == 32)
        #expect(unsigned256.isBitSet(at: 0))
        #expect(unsigned512.bytes64.count == 64)
        #expect(fullWidthProduct.bytes64.count == 64)
    }

    @Test("Compute Hash160 known-answer values across padding boundaries")
    func computeHash160KnownAnswerValuesAcrossPaddingBoundaries() throws {
        let vectors: [(Data, Data)] = [
            (Data("opal-api-facade".utf8), hash160ShortPayloadExpectedValue),
            (Data((0..<55).map { UInt8($0) }), try Data(hexadecimal: "bf13f7b98f39c80e64ac320ce6550f2f1faa1ce1")),
            (Data((0..<56).map { UInt8($0) }), try Data(hexadecimal: "6e02e5a92245d871fa8b65679d9f2457164ecd6f")),
            (Data((0..<64).map { UInt8($0) }), try Data(hexadecimal: "dd21d9434f79e153b82e7d204ea5279200d0d022")),
            (Data((0..<80).map { UInt8($0) }), try Data(hexadecimal: "b925a791a40f5bf59ef303b00f7c9970818dbe2b"))
        ]

        for vector in vectors {
            #expect(OpalCrypto.Hashing.hash160(vector.0) == vector.1)
        }
    }

    @Test("Base58 encoding accepts sliced Data payloads")
    func validateBase58EncodingAcceptsSlicedDataPayloads() {
        let backingData = Data([0xFF, 0x00, 0x01, 0x02, 0x03])
        let slicedPayload = backingData.dropFirst()
        let normalizedPayload = Data(slicedPayload)
        let encoded = OpalCrypto.Encoding.encodeBase58(slicedPayload)

        #expect(encoded == OpalCrypto.Encoding.encodeBase58(normalizedPayload))
        #expect(
            OpalCrypto.Encoding.decodeBase58(
                encoded,
                maximumDecodedByteCount: normalizedPayload.count
            ) == normalizedPayload
        )
    }

    @Test("Base32 byte mode preserves canonical leading zero representations")
    func preserveCanonicalBase32ByteModeRepresentations() throws {
        // The nonzero suffix is an integer written in radix 32, with no trailing bit padding.
        let vectors: [(Data, String)] = [
            (Data(), ""),
            (Data([0x00]), "q"),
            (Data([0x00, 0x00, 0x00]), "qqq"),
            (Data([0x1F]), "l"),
            (Data([0x20]), "pq"),
            (Data([0xFF]), "8l"),
            (Data([0x01, 0x00]), "gq"),
            (Data([0x03, 0xFF]), "ll"),
            (Data([0x04, 0x00]), "pqq"),
            (Data([0x00, 0x00, 0x01]), "qqp"),
            (Data([0x00, 0x10, 0xFF, 0x00]), "qpplcq"),
            (Data([0x00, 0x00, 0x00, 0x02]), "qqqz"),
            (Data([0x00, 0x00, 0x3E, 0x75]), "qq0n4"),
            (Data([0x00, 0x01, 0x00, 0x00, 0x00]), "qsqqqq"),
            (Data([0x01, 0x02, 0x03, 0x04, 0x05]), "ypqxpq9"),
            (Data([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]), "pqgpsgpgx"),
            (Data([0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10]), "0ah96npm9gvss")
        ]

        for (bytes, text) in vectors {
            let sliced = (Data([0xFF]) + bytes + Data([0xEE])).dropFirst().dropLast()
            #expect(OpalCrypto.Encoding.encodeBase32(bytes: sliced) == text)
            let decoded = try OpalCrypto.Encoding.decodeBase32Bytes(
                text.uppercased(),
                maximumDecodedByteCount: bytes.count
            )
            #expect(decoded == bytes)
        }
    }

    @Test("Base32 byte mode preserves every aligned block in large inputs")
    func preserveLargeBase32ByteModeBlocks() throws {
        // Five bytes are eight radix-32 digits. Repeating the block keeps that alignment.
        let bytes = Data([0, 0]) + Data(repeating: 0xA5, count: 5 * 1_024)
        let text = "qq" + String(repeating: "5kj6tfd9", count: 1_024)
        #expect(OpalCrypto.Encoding.encodeBase32(bytes: bytes) == text)
        #expect(try OpalCrypto.Encoding.decodeBase32Bytes(text, maximumDecodedByteCount: .max) == bytes)
        #expect(throws: OpalCrypto.Encoding.Error.decodedDataExceedsMaximumByteCount(maximum: bytes.count - 1)) {
            _ = try OpalCrypto.Encoding.decodeBase32Bytes(text, maximumDecodedByteCount: bytes.count - 1)
        }
    }

    @Test("Base32 byte mode reports the first invalid or oversized prefix after checking case")
    func validateBase32ByteModeErrorOrder() {
        let vectors: [(String, Int, OpalCrypto.Encoding.Error)] = [
            ("qP", -1, .invalidCharacterFound),
            ("qP", 0, .invalidCharacterFound),
            ("qB", 0, .invalidCharacterFound),
            ("!", -1, .invalidMaximumDecodedByteCount(actual: -1)),
            ("8lé", 1, .invalidCharacterFound),
            ("gq!", 1, .decodedDataExceedsMaximumByteCount(maximum: 1)),
            ("qq!", 1, .decodedDataExceedsMaximumByteCount(maximum: 1))
        ]
        for (text, maximum, error) in vectors {
            #expect(throws: error) {
                _ = try OpalCrypto.Encoding.decodeBase32Bytes(text, maximumDecodedByteCount: maximum)
            }
        }
    }

    @Test("Five-bit values normalize sliced raw input")
    func normalizeFiveBitValuesFromSlicedRawInput() throws {
        let fiveBitValueData = Data([0x01, 0x02, 0x1F])
        let slicedFiveBitValueData = (Data([0xFF]) + fiveBitValueData + Data([0xEE]))
            .dropFirst()
            .dropLast()
        let fiveBitValues = try OpalCrypto.Encoding.FiveBitValues(
            rawRepresentation: slicedFiveBitValueData
        )

        #expect(fiveBitValues.rawRepresentation == fiveBitValueData)
        #expect(fiveBitValues.rawRepresentation.startIndex == 0)
        #expect(fiveBitValues.rawRepresentation[0] == 0x01)
    }

    @Test("Reject invalid Base32 decode characters through the public facade")
    func validateBase32DecodeRejectsInvalidCharactersThroughPublicFacade() {
        #expect(throws: OpalCrypto.Encoding.Error.invalidCharacterFound) {
            _ = try OpalCrypto.Encoding.decodeBase32Values("!")
        }
    }

    @Test("Reject mixed-case Base32 decode in five-bit mode")
    func validateBase32DecodeRejectsMixedCaseInFiveBitMode() {
        #expect(throws: OpalCrypto.Encoding.Error.invalidCharacterFound) {
            _ = try OpalCrypto.Encoding.decodeBase32Values("qP")
        }
    }

    @Test("Reject mixed-case Base32 decode in byte mode")
    func validateBase32DecodeRejectsMixedCaseInByteMode() {
        #expect(throws: OpalCrypto.Encoding.Error.invalidCharacterFound) {
            _ = try OpalCrypto.Encoding.decodeBase32Bytes(
                "qP",
                maximumDecodedByteCount: 8
            )
        }
    }
}
