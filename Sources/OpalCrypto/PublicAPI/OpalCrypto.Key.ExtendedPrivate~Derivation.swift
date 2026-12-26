// OpalCrypto.Key.ExtendedPrivate~Derivation.swift

extension OpalCrypto.Key.ExtendedPrivate {
    /// Derives a child extended private key at the given BIP-32 indices.
    ///
    /// The returned key is secret-bearing. Hardened and non-hardened private derivation are both allowed by this API.
    public func derived(indices: [UInt32]) throws -> OpalCrypto.Key.ExtendedPrivate {
        do {
            let child = try ExtendedKeyDerivationModel.derivePrivatePath(
                from: payload,
                parsedPrivateKeyModel: parsedPrivateKeyModel,
                indices: indices
            )
            return OpalCrypto.Key.ExtendedPrivate(
                payload: child.payload,
                parsedPrivateKeyModel: child.parsedPrivateKeyModel
            )
        } catch let error as ExtendedKeyDerivationModel.Error {
            throw Self.mapDerivationError(error)
        }
    }

    private static func mapDerivationError(_ error: ExtendedKeyDerivationModel.Error) -> OpalCrypto.Key.ExtendedPrivate.Error {
        switch error {
        case .depthOverflow:
            return .depthOverflow
        case .invalidSeed,
             .invalidKeyKind,
             .hardenedDerivationRequiresPrivateKey,
             .invalidDerivedKey:
            return .invalidDerivedKey
        }
    }
}
