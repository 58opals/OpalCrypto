# Opal Crypto

Status: Developer Preview. The latest tag is `v0.2.0`. Secret-scalar operations have not completed constant-time hardening and security review; do not use this preview for production key handling.

Opal Crypto is the lowest-level cryptography package in the Swift stack. It exposes a strict, facade-first `OpalCrypto` namespace for keys, BCH and BIP340 signatures, bounded RSA blind signatures, NIP-44 v2 encrypted payloads, authenticated encryption, hashing, secure random bytes, encoding, derivation, and numeric helpers without leaking implementation details into downstream code.

## Audience

Use Opal Crypto when you are building or testing Swift software that needs typed BCH or BIP340 cryptographic capabilities behind one public facade. Downstream code should integrate through `OpalCrypto` instead of depending on internal implementation types or source layout.

## Requirements

- Swift tools version: `6.4`
- Platforms:
  - `macOS 27.3`
  - `iOS 27.3`
  - `watchOS 27.3`
  - `tvOS 27.3`
  - `visionOS 27.3`
- Xcode's Metal Toolchain component. Install and verify it with:

  ```sh
  xcodebuild -downloadComponent MetalToolchain
  metal_path="$(/usr/bin/xcrun --toolchain MetalToolchain --find metal)"
  test -x "$metal_path"
  test -x "$(dirname "$metal_path")/metallib"
  ```

Use the Xcode 27 family with a compiler supporting Swift tools 6.4 and Swift 6 language mode. The supported platform versions above are 27.3 deployment minimums; a newer selected 27.x SDK does not raise them. Before validation, record the active developer-directory selection and overrides, Xcode build, effective Swift compiler and each selected SDK version/path. Record the Metal compiler version and both tool paths separately. After any of these inputs changes, use a new external scratch or derived-data lane and rerun the affected builds and tests with the existing dependency lock. Preserve earlier receipts and normal compiler/plugin security settings. Previous CPU/Metal correctness and performance evidence retains its original hardware and toolchain bindings; an IDE update does not requalify it.

## Installation

For reproducible review of the current Swift 6.4 / OS 27 stack, pin an inspected public `develop` revision. Replace the placeholder below with the full commit hash of the reviewed published candidate:

```swift
dependencies: [
    .package(url: "https://github.com/58opals/OpalCrypto.git", revision: "<reviewed-public-develop-commit>")
]
```

Then add `"OpalCrypto"` to the target dependency list where you need it.

The published `v0.2.0` release remains available to version-based consumers and uses the stable `OpalDiagnostics` `v0.2.0` release. The historical `v0.1.3` manifest contains a branch-based `OpalDiagnostics` requirement and cannot be selected with a version-based package requirement. The current integration's exact public Diagnostics revision is declared in [Package.swift](Package.swift), with the complete graph retained in [Package.resolved](Package.resolved). Use those declarations when selecting direct sibling requirements; no new SemVer tag is implied.

## Quick Start

```swift
import Foundation
import OpalCrypto

let privateKey = try OpalCrypto.Secp256k1.PrivateKey.generate()
let publicKey = try OpalCrypto.Secp256k1.derivePublicKey(from: privateKey)
let message = Data("opal-ecdsa-message".utf8)

let signature = try OpalCrypto.Signature.ECDSA.signSHA256(
    message: message,
    privateKey: privateKey,
    format: .der
)
let isValid = try signature.verifySHA256(
    message: message,
    publicKey: publicKey
)
```

The explicit ECDSA message operations hash once with SHA-256. To supply a precomputed 32-byte digest without hashing it again, use `ECDSA.sign(digest:privateKey:)` and `signature.verify(digest:publicKey:)`. For Bitcoin Cash Schnorr signatures, construct a `Signature.Digest`, then use `Signature.Schnorr.sign(digest:privateKey:)` and `signature.verify(digest:publicKey:)`; hashing remains the caller's responsibility. Genuine BIP340 is a separate `Signature.BIP340` API with a validated 32-byte x-only verification key and explicit 32-byte `AuxiliaryRandomness` supplied to `SigningKey.signBIP340(digest:auxiliaryRandomness:)`.

## Key Capabilities

- `Signature`: typed ECDSA, Bitcoin Cash Schnorr, and BIP340 signatures; 32-byte digests; SEC1 and x-only verification keys; facade-owned formats; nonce policies; and immutable BCH Schnorr verification batches.
- `RSABSSA`: RFC 9474 randomized RSA blind-signature preparation, exact client-state recovery for app-owned authenticated encryption, blind signing, finalization, and verification for one strict RSA-2048/SHA-384/PSS profile, with opaque nonpersistent signing keys and RFC 9578-style public-key encoding.
- `Secp256k1`: typed private keys, public keys, scalars, legacy shared-secret digests, hardened shared-point x-coordinate derivation, tweak-add, batch public-key derivation, and batch shared-secret derivation for higher-level scan workloads.
- `SecureRandom`: operating-system secure random bytes behind an explicit `1...1024` allocation-safety boundary. This bound is an OpalCrypto resource limit, not a protocol constant.
- `Nostr.NIP44`: NIP-44 v2 conversation-key derivation, ChaCha20 encryption, HMAC-SHA256 authentication, standard padding, and canonical base64 payloads with explicit caller-owned resource limits.
- `AuthenticatedEncryption.AES256GCM`: typed 256-bit keys, 96-bit nonces, bounded combined sealed-box import, authenticated-data binding, and standard AES-GCM seal/open operations without exposing CryptoKit types.
- `Key`: WIF, BIP-39 mnemonics, extended private/public keys, and focused non-hardened BIP-32 child derivation from an explicit key and chain code.
- `Hashing`: SHA-256, Hash256, Hash160, HMAC-SHA256, and HMAC-SHA512 helpers.
- `Encoding`: Base58 plus Bech32-style Base32 and polymod checksum primitives, with explicit decoded-byte budgets.
- `KeyDerivation`: RFC 5869 HKDF-HMAC-SHA-256 plus PBKDF2-HMAC-SHA-512 with a 64-byte default output and an explicit HMAC-work budget.
- `Numeric`: `UInt256`, `UInt512`, and budgeted `BigUnsignedInteger` facade wrappers.

The Base32 APIs use the Bech32 alphabet and stay intentionally low-level. Use nonthrowing `encodeBase32(bytes:)` with `decodeBase32Bytes(_:maximumDecodedByteCount:)` for byte-mode radix conversion, and `Encoding.FiveBitValues` with nonthrowing `encodeBase32(values:)` and `decodeBase32Values(_:)` for five-bit symbol mode. Base58 decoding offers `decodeBase58IfValid(_:maximumDecodedByteCount:)` for optional failure and `decodeBase58Validating(_:maximumDecodedByteCount:)` for an explicit error.

See [docs/public-api.md](docs/public-api.md) for the typed public facade shape.

## Boundaries

- In scope: facade-first cryptography for BCH operations, genuine BIP340 signatures over typed 32-byte digests, bounded RFC 9474 RSA blind signatures, NIP-44 v2 encrypted payloads, AES-256-GCM authenticated encryption, secp256k1 keys, hashing, bounded secure randomness, encoding, key derivation, and numeric primitives.
- Out of scope: wallet or app-domain orchestration, address management, RPA scan policy, mailbox routing, Nostr event kinds or codecs, network or protocol/runtime responsibilities, non-Swift expansion, or reliance on internal implementation details as public API. Higher-level packages own their protocol construction; Opal Crypto only supplies the cryptographic computation primitives they need.

See [docs/engineering-principles.md](docs/engineering-principles.md) for the Swift-first implementation boundary, Apple-native acceleration policy, and benchmark-backed performance expectations. Ownership and security invariants are documented there. See [docs/performance-roadmap.md](docs/performance-roadmap.md) for the CPU-to-Metal optimization stages, and [docs/metal-readiness.md](docs/metal-readiness.md) for the current Metal qualification boundary.

## Testing

Tests own cryptographic vectors, malformed-input rejection, typed byte-value construction, secret handling, and CPU/Metal equivalence. Keep shared constructor validation in the byte-value suites and signature suites focused on signing, verification, and signature-specific failures. Canonical vectors and distinct rejection boundaries remain required when consolidating repeated setup.

The default development command builds the tests once, checks a small set of byte-value, hashing/encoding, secure-random, canonical BIP340, standards-resource provenance, selected NIP-44/NIST fixture identities and Metal-toolchain contracts, and executes them from that same build. It prints the selected definition count; it is not complete cryptographic or CPU/Metal assurance.

```sh
sh scripts/validate.sh
sh scripts/validate.sh focused PublicAPIBitcoinImprovementProposal340Validator
sh scripts/validate.sh --list assurance
```

`focused` accepts a literal substring of a discovered suite or test identifier, including a complete identifier. Empty, malformed or unmatched selections fail. Successful discovery alone is insufficient: execution must produce a native result containing non-skipped tests. `--list` builds/discovers and prints the exact selection without executing it. Set `OPAL_VALIDATION_SCRATCH_PATH` to a per-repository, toolchain-compatible cache when needed; the default is `.build/validation`. Only the current invocation uses `--skip-build`, immediately after discovery has built the same path and options. No persistent receipt can bypass a later build.

Run complete normal assurance explicitly before publishing a cryptographic candidate or accepting performance-sensitive changes:

```sh
sh scripts/validate.sh assurance
```

Both lanes use only the tracked resolved versions and reject lock drift. CI additionally resolves and verifies the unchanged published graph before compilation. Pull requests and branch pushes run development checks; `main`, tags and an explicit `workflow_dispatch` assurance selection run complete normal assurance and the release smoke benchmarks. Hardware-specific Metal qualification and existing opt-in performance checks remain separate requirements in the documents below.

For a raw SwiftPM invocation, preserve the published graph:

```bash
swift package resolve
git diff --exit-code -- Package.resolved
swift test --force-resolved-versions
```

For a quick release-mode performance smoke run:

```bash
swift run -c release OpalCryptoBenchmarks -- --suite smoke
```

See [docs/benchmarks.md](docs/benchmarks.md) for benchmark suites, JSONL artifacts, and same-machine comparison guidance. See [docs/performance-roadmap.md](docs/performance-roadmap.md) for the staged performance roadmap.

## License

Opal Crypto is available under the [Apache License 2.0](LICENSE). Copyright 2026 58 Opals. Bundled wordlists and attributed test data retain their [upstream provenance and notices](docs/standards-data-notices.md).

## Further Context

See [docs/context.md](docs/context.md) for package role, repo boundaries, and integration expectations.
