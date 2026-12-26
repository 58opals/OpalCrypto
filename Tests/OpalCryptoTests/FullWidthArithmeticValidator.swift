// FullWidthArithmeticValidator.swift

import Foundation
import Testing
@testable import OpalCrypto

@Suite("Full-width arithmetic")
struct FullWidthArithmeticValidator {
    // Expected bytes were computed with Python's arbitrary-precision integers.
    @Test("The maximum UInt256 product carries through all eight words")
    func maximumProduct() throws {
        let maximum = try OpalCrypto.Numeric.UInt256(data32Bytes: Data(repeating: 0xff, count: 32))
        let expected = try Data(hexadecimal:
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe"
                + "0000000000000000000000000000000000000000000000000000000000000001"
        )
        #expect(maximum.multiplyFullWidth(by: maximum).bytes64 == expected)
        #expect(maximum.squareFullWidth().bytes64 == expected)
    }

    @Test("Mixed UInt256 operands preserve both halves of their product and square")
    func mixedProducts() throws {
        let left = try OpalCrypto.Numeric.UInt256(data32Bytes: Data(
            hexadecimal: "feedfacecafebeef0123456789abcdef8000000000000000fffffffffffffffd"
        ))
        let right = try OpalCrypto.Numeric.UInt256(data32Bytes: Data(
            hexadecimal: "fffffffefffffc2f0000000000000001ffffffffffffffffdeadc0dec0ffee11"
        ))
        let product = try Data(hexadecimal:
            "feedfacdcc10c0534bea5743d251da669c944789ad508ed76117f66168cce0a3"
                + "7aaf152658ac915d408a90249f6dd5e15eadc0dec0ffee1163f6bd63bd0035cd"
        )
        let square = try Data(hexadecimal:
            "fddd1aecb36dea14aca732b74db150a047c518718deffddfdba51d0db09bf0e8"
                + "48b2a9f6515f2244f92c5f92c5f92c63fffffffffffffffa0000000000000009"
        )
        #expect(left.multiplyFullWidth(by: right).bytes64 == product)
        #expect(left.squareFullWidth().bytes64 == square)
    }

    private static let scalarVectors: [(String, String)] = [
        ("0", "0"),
        // Subtracting the correction from 2^192 borrows across three zero words.
        (
            "fffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
            "fffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
        ),
        (
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140",
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140"
        ),
        ("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", "0"),
        ("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364142", "1"),
        (
            "10000000000000000000000000000000000000000000000000000000000000000",
            "14551231950b75fc4402da1732fc9bebf"
        ),
        (
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                + "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "9d671cd581c69bc5e697f5e45bcd07c6741496c20e7cf878896cf21467d7d13f"
        ),
        (
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe"
                + "6298e32a7e39643a19680a1ba432f83ad13c8c57423a674bb6c0af5ec7f1ed7f",
            "0"
        ),
        (
            "fffffffffffffffffffffffffffffffd755db9cd5e9140777fa4bd19a06c8281"
                + "9d671cd581c69bc5e697f5e45bcd07c7b965b9db5f34583cc99a938797a19000",
            "1"
        ),
        (
            "feedfacecafebeef0123456789abcdef8000000000000000fffffffffffffffd"
                + "fffffffefffffc2f0000000000000001ffffffffffffffffdeadc0dec0ffee11",
            "1cd47c25fa4654c948311d4feacddb98edec92cd0fa1a5165f06d00c1382395a"
        )
    ]

    @Test(
        "Scalar reduction preserves order boundaries and upper-word carries",
        arguments: scalarVectors
    )
    func scalarResidue(input: String, expected: String) throws {
        let wide = try Unsigned512BitIntegerModel(data64Bytes: Data(
            hexadecimal: String(repeating: "0", count: 128 - input.count) + input
        ))
        let residue = try Data(hexadecimal: String(repeating: "0", count: 64 - expected.count) + expected)
        #expect(ScalarReductionModel.reduce(wide).data32Bytes == residue)
    }

    @Test(
        "Reduction returns the canonical residue for arbitrary 512-bit inputs",
        arguments: [
            // p - 1, p, p + 1 and 2^256
            (
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e",
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e"
            ),
            ("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", "0"),
            ("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30", "1"),
            ("10000000000000000000000000000000000000000000000000000000000000000", "1000003d1"),
            // 2^192 - (2^32 + 977) exercises a borrow across zero words.
            (
                "fffffffffffffffffffffffffffffffffffffffefffffc2f",
                "fffffffffffffffffffffffffffffffffffffffefffffc2f"
            ),
            // 2^512 - (2^32 + 977)^2 is a multiple of p.
            (
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                    + "fffffffffffffffffffffffffffffffffffffffffffffffefffff85dfff16f5f",
                "0"
            ),
            (String(repeating: "f", count: 128), "1000007a2000e90a0"),
            (
                "feedfacecafebeef0123456789abcdef8000000000000000fffffffffffffffd"
                    + "fffffffefffffc2f0000000000000001ffffffffffffffffdeadc0dec0ffee11",
                "b538ee22b759efb9e147ae13e8acef0980000001000003d1dd9bc344ab4893fa"
            )
        ]
    )
    func canonicalResidue(input: String, expected: String) throws {
        let wide = try Unsigned512BitIntegerModel(data64Bytes: Data(
            hexadecimal: String(repeating: "0", count: 128 - input.count) + input
        ))
        let residue = try Data(hexadecimal: String(repeating: "0", count: 64 - expected.count) + expected)
        #expect(FieldReductionModel.reduce(wide).data32Bytes == residue)
    }
}
