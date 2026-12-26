// MnemonicWordListRepository+WordListData.swift

import Foundation

extension MnemonicWordListRepository {
    internal struct WordListData: Sendable, Equatable {
        internal let words: [OpalCrypto.Key.Mnemonic.Word]
        internal let indexLookup: [String: Int]
    }
}
