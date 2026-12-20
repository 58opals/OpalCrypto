// Base32EncodingCodec+Error.swift

extension Base32EncodingCodec {
    internal enum Error: Swift.Error, Equatable {
        case invalidCharacterFound
        case invalidMaximumDecodedByteCount(actual: Int)
        case decodedDataExceedsMaximumByteCount(maximum: Int)
    }
}
