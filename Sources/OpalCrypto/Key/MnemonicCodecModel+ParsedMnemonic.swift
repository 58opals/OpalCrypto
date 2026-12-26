// MnemonicCodecModel+ParsedMnemonic.swift

import Foundation

extension MnemonicCodecModel {
    internal struct ParsedMnemonic: Sendable, Equatable {
        internal let words: [OpalCrypto.Key.Mnemonic.Word]
        internal let length: OpalCrypto.Key.Mnemonic.Length
        internal let language: OpalCrypto.Key.Mnemonic.Word.Language
    }
}
