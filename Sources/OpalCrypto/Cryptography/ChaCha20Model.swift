// ChaCha20Model.swift

import Foundation

enum ChaCha20Model {
    private typealias State = InlineArray<16, UInt32>

    static func crypt(
        _ data: inout Data,
        key: Data,
        nonce: Data,
        initialCounter: UInt32 = 0
    ) {
        precondition(key.count == 32)
        precondition(nonce.count == 12)
        var initialState: State = [
            0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
            0, 0, 0, 0, 0, 0, 0, 0,
            initialCounter, 0, 0, 0
        ]
        // SAFETY: The checked lengths supply eight key words and three nonce
        // words. Unaligned loads support slices, and neither buffer escapes.
        key.withUnsafeBytes { bytes in
            for index in 0 ..< 8 {
                let word = bytes.loadUnaligned(fromByteOffset: index * 4, as: UInt32.self)
                initialState[4 + index] = UInt32(littleEndian: word)
            }
        }
        nonce.withUnsafeBytes { bytes in
            for index in 0 ..< 3 {
                let word = bytes.loadUnaligned(fromByteOffset: index * 4, as: UInt32.self)
                initialState[13 + index] = UInt32(littleEndian: word)
            }
        }

        // SAFETY: Each block holds 16 contiguous little-endian words. XOR only
        // the bytes remaining in the exclusive Data borrow, including a short
        // final block. Both views stay inside their respective closures.
        data.withUnsafeMutableBytes { (bytes: UnsafeMutableRawBufferPointer) in
            for offset in stride(from: 0, to: bytes.count, by: 64) {
                let block = keyStreamBlock(initialState)
                let byteCount = min(64, bytes.count - offset)
                withUnsafeBytes(of: block) { stream in
                    for index in 0 ..< byteCount {
                        bytes[offset + index] ^= stream[index]
                    }
                }
                initialState[12] &+= 1
            }
        }
    }

    private static func keyStreamBlock(_ initialState: State) -> State {
        var state = initialState
        for _ in 0 ..< 10 {
            quarterRound(&state, 0, 4, 8, 12)
            quarterRound(&state, 1, 5, 9, 13)
            quarterRound(&state, 2, 6, 10, 14)
            quarterRound(&state, 3, 7, 11, 15)
            quarterRound(&state, 0, 5, 10, 15)
            quarterRound(&state, 1, 6, 11, 12)
            quarterRound(&state, 2, 7, 8, 13)
            quarterRound(&state, 3, 4, 9, 14)
        }
        for index in 0 ..< 16 {
            state[index] = (state[index] &+ initialState[index]).littleEndian
        }
        return state
    }

    @inline(__always)
    private static func quarterRound(
        _ state: inout State,
        _ a: Int,
        _ b: Int,
        _ c: Int,
        _ d: Int
    ) {
        state[a] &+= state[b]
        state[d] = (state[d] ^ state[a]).rotatedLeft(by: 16)
        state[c] &+= state[d]
        state[b] = (state[b] ^ state[c]).rotatedLeft(by: 12)
        state[a] &+= state[b]
        state[d] = (state[d] ^ state[a]).rotatedLeft(by: 8)
        state[c] &+= state[d]
        state[b] = (state[b] ^ state[c]).rotatedLeft(by: 7)
    }
}

private extension UInt32 {
    func rotatedLeft(by count: UInt32) -> UInt32 {
        (self << count) | (self >> (32 - count))
    }
}
