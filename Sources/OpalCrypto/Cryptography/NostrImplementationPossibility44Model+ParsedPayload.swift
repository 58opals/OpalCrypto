// NostrImplementationPossibility44Model+ParsedPayload.swift

import Foundation

extension NostrImplementationPossibility44Model {
    struct ParsedPayload: Sendable, Equatable {
        let authenticatedData: Data
        let authenticationCode: Data

        var nonce: Data { authenticatedData.prefix(nonceByteCount) }
        var ciphertext: Data { authenticatedData.dropFirst(nonceByteCount) }
    }
}
