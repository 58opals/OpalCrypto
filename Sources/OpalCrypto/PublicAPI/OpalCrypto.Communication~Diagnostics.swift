// OpalCrypto.Communication~Diagnostics.swift

import Foundation
import OpalDiagnostics


extension OpalCrypto.Communication {
    static func recordCommunication(
        event: OpalDiagnostics.Event,
        fields: @autoclosure () -> [OpalDiagnostics.Field]
    ) {
        OpalDiagnostics.logger(category: OpalDiagnostics.Category.communication).record(
            event: event,
            level: .opalCryptoDefault(for: event),
            fields: fields
        )
    }

    static func recordCommunicationFailed(
        event: OpalDiagnostics.Event,
        error: Swift.Error,
        fields: @autoclosure () -> [OpalDiagnostics.Field]
    ) {
        recordCommunication(
            event: event,
            fields: fields() + OpalDiagnostics.Field.errorFields(error)
        )
    }

    static func mapError(_ error: CommunicationBoxModel.Error) -> Error {
        switch error {
        case .invalidMessageLength(let actual), .messageTooLong(let actual):
            return .messageTooLong(maximum: Int(clamping: UInt32.max), actual: actual)
        case .invalidPrivateKeyLength(let actual):
            return .invalidPrivateKeyLength(expected: 32, actual: actual)
        case .invalidPrivateKey:
            return .invalidPrivateKey
        case .invalidSymmetricKeyLength(let actual):
            return .invalidSymmetricKeyLength(expected: 32, actual: actual)
        case .invalidPaddedPlaintextLength(let minimum, let actual):
            return .invalidPaddedPlaintextLength(minimum: minimum, actual: actual)
        case .paddedPlaintextLengthNotMultipleOf16(let actual):
            return .paddedPlaintextLengthMustBeMultipleOf16(actual: actual)
        case .ciphertextByteCountExceedsMaximum(let maximum, let actual):
            return .ciphertextByteCountExceedsMaximum(maximum: maximum, actual: actual)
        case .ciphertextByteCountOverflow:
            return .ciphertextByteCountOverflow
        case .invalidCiphertext:
            return .invalidCiphertext
        case .cryptographyFailure:
            return .cryptographyFailure
        }
    }
}
