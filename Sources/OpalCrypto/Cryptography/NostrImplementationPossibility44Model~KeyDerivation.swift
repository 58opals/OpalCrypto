// NostrImplementationPossibility44Model~KeyDerivation.swift

import Foundation

extension NostrImplementationPossibility44Model {
    static func deriveMessageKeys(
        conversationKey: Data,
        nonce: Data
    ) -> MessageKeys {
        precondition(conversationKey.count == 32)
        precondition(nonce.count == nonceByteCount)
        let expandedKey = expandKey(
            pseudorandomKey: conversationKey,
            information: nonce,
            outputByteCount: 76
        )
        return MessageKeys(
            chachaKey: expandedKey[0 ..< 32],
            chachaNonce: expandedKey[32 ..< 44],
            authenticationKey: expandedKey[44 ..< 76]
        )
    }

    private static func expandKey(
        pseudorandomKey: Data,
        information: Data,
        outputByteCount: Int
    ) -> Data {
        var output = Data(capacity: outputByteCount)
        var blockInput = Data(capacity: 32 + information.count + 1)
        var previousBlock = Data()
        var counter: UInt8 = 1

        while output.count < outputByteCount {
            blockInput.removeAll(keepingCapacity: true)
            blockInput.append(previousBlock)
            blockInput.append(information)
            blockInput.append(counter)
            previousBlock =
                HashBasedMessageAuthenticationCodeSecureHashAlgorithm256Model
                    .hash(blockInput, key: pseudorandomKey)
            output.append(previousBlock.prefix(outputByteCount - output.count))
            counter &+= 1
        }
        return output
    }

    static func authenticationCode(for authenticatedData: Data, key: Data) -> Data {
        HashBasedMessageAuthenticationCodeSecureHashAlgorithm256Model
            .hash(authenticatedData, key: key)
    }
}
