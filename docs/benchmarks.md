# Benchmark Workflow

Opal Crypto benchmarks are same-machine evidence for performance-sensitive cryptography work. Treat them as decision support after correctness passes, not as universal timing claims across hardware, OS versions, toolchains, or thermal states.

See [performance-roadmap.md](performance-roadmap.md) for the CPU-to-Metal staging model and [metal-readiness.md](metal-readiness.md) for the current Metal readiness and production qualification gate.

## Correctness First

Run [complete normal assurance](../README.md#testing) with the tracked dependency versions before relying on benchmark results.

```bash
sh scripts/validate.sh assurance
```

For changes to batch derivation, cached-key verification, arithmetic shortcuts or other performance-sensitive internals, also run assurance with the performance smoke checks enabled.

```bash
OPALCRYPTO_RUN_PERF_TESTS=1 sh scripts/validate.sh assurance
```

## Benchmark Commands

List the benchmarks selected by the default `full` suite:

```bash
swift run -c release OpalCryptoBenchmarks -- --list
```

Run a quick representative smoke benchmark:

```bash
swift run -c release OpalCryptoBenchmarks -- --suite smoke
```

Run hot-path cryptography benchmarks:

```bash
swift run -c release OpalCryptoBenchmarks -- --suite hot
```

Unfiltered `metal` and `full` runs include forced production Metal cases. Completing either suite requires the [qualified Mac profile](#production-schnorr-batch-qualification). For separate cached-key and varying-key comparisons on the benchmark host, use the [performance-spike workflow](#metal-performance-spike-workflow).

Run the complete Metal suite on the qualified profile with two warmups and five samples.

```bash
swift run -c release OpalCryptoBenchmarks -- --suite metal --warmups 2 --samples 5
```

Run the exclusive Metal correctness validator instead of a timed suite:

```bash
swift run -c release OpalCryptoBenchmarks -- --validate-metal
```

`--warmups` and `--samples` accept positive integers. Their defaults remain one warmup and three measured samples. `--validate-metal` cannot be combined with a suite, filter, list, output, warmup, or sample option.

Filter by benchmark name with a case-insensitive substring:

```bash
swift run -c release OpalCryptoBenchmarks -- --suite hot --filter Schnorr
```

Measure public RSA-2048 blind-request preparation and a complete blind-signing round trip with:

```bash
swift run -c release OpalCryptoBenchmarks -- --suite hot --filter RSABSSA --warmups 2 --samples 7 --output .build/opalcrypto-benchmarks/rsabssa.jsonl
```

Both cases use the same fixed message and 32 operations per measured sample. The first unmeasured warmup acquires a process-local attempt key; every operation still creates a fresh randomized request. Request preparation includes typed-width checks and recovery-state serialization. The round trip also signs, finalizes and verifies the resulting signature, failing on a verification error. Checksums contain sizes only and are not cryptographic equivalence evidence; retain the conformance and restoration tests as correctness gates.

Compare multiple fresh processes with unchanged benchmark source, options, build configuration and machine conditions. Keys are regenerated between processes, so keep that variation explicit when reporting per-process medians and ranges. These measurements do not qualify a protocol runtime or live Fusion execution.

On October 26, 2026, reusing the accepted blinding factor's inverse was measured on an Apple M1 Max with macOS 27.0.1, Xcode 27.2 and Swift 6.4.2. Three fresh Release processes per implementation used the command settings above. The table reports medians of the three process medians; all recorded thermal states were nominal and Low Power Mode was disabled.

| Public operation | Before | After | Time reduction |
| --- | ---: | ---: | ---: |
| RSA-2048 request preparation | 7.145 ms | 5.224 ms | 26.9% |
| RSA-2048 blind-signing round trip | 13.980 ms | 11.842 ms | 15.3% |

These same-host observations include regenerated-key variation and do not predict other hardware, configurations or complete application workloads. The optimization keeps the accepted factor and its inverse together only within that request. Deterministic construction and restoration still validate their supplied factor and compute its inverse; message validation, rejection sampling and request/signature binding remain unchanged.

Subsequent measurements on the same host compared in-place limb operations in the existing binary inverse and retained public-point precomputation in Pedersen setup. Each implementation used three fresh Release processes, two warmups and seven samples, with identical benchmark source and nominal thermal state. Low Power Mode was disabled. The table reports medians of the three process medians; the before/after process-median ranges did not overlap in these runs.

| Public operation | Before | After | Time reduction |
| --- | ---: | ---: | ---: |
| RSA-2048 request preparation | 5.230 ms | 3.322 ms | 36.5% |
| RSA-2048 blind-signing round trip | 12.194 ms | 10.270 ms | 15.8% |
| Pedersen 23 commitments with reused setup | 7.033 ms | 1.019 ms | 85.5% |
| Pedersen fresh setup and 23 commitments | 7.183 ms | 1.422 ms | 80.2% |

The RSA cases retain the randomized workload described above. In-place inverse operations preserve the algorithm and validation while reducing temporary allocations. Pedersen setup retains four immutable tables derived from its validated public points, approximately 4 KiB per setup, without caching nonces or commitment results. The fresh-setup case includes the precomputation cost.

Run the Pedersen cases with:

```bash
swift run -c release OpalCryptoBenchmarks -- --suite hot --filter Pedersen --warmups 2 --samples 7 --output .build/opalcrypto-benchmarks/pedersen.jsonl
```

Each Pedersen sample performs eight batches of 23 commitments. A batch uses fixed nonces 1 through 23, amounts −100,000 and 99,800 for the first two commitments, and zero for the remainder. These representative inputs do not model every application's amounts. Checksums inspect public commitment encoding and are not equivalence evidence; independent direct-formula tests and the existing vectors remain correctness gates. These observed reductions do not establish a complete application speedup or qualify live Fusion execution.

Capture a JSONL artifact under the ignored SwiftPM build directory:

```bash
swift run -c release OpalCryptoBenchmarks -- --suite full --output .build/opalcrypto-benchmarks/full.jsonl
```

## Suites

- `smoke`: representative quick checks across public-key derivation, cached signature verification, PBKDF2, and encoding.
- `hot`: secp256k1 public-key derivation, batch derivation, batch shared-secret derivation, receiver-scan cryptographic proxy work, signature, cached-key, field/scalar arithmetic, and point multiplication benchmarks.
- `metal`: serial and multicore Swift Schnorr baselines, raw-key multicore end-to-end baselines, cached-key and varying-key Metal preparation, warm verification, end-to-end verification, and supported threadgroup-width sweeps.
- `full`: every benchmark in the executable target.

## Output

The executable keeps human-readable stdout summaries and emits JSONL records. Each run starts with a `benchmark_run` metadata record, emits one `benchmark` record per executed benchmark, and ends with a `benchmark_summary` record containing the executed benchmark count and checksum.

Schema-version 2 run metadata includes the active CPU count, power and thermal state, Swift version, OS and build configuration. Metal hosts also report the device and Apple GPU family. Runs using the benchmark host's Metal verification pipeline report its execution width, supported and selected threadgroup widths, and cold initialization time. Instrumented cases include per-sample preparation, upload, dispatch/wait, readback/validation, key mode, record count and threadgroup width. Production API timings cover the whole operation.

When `--output` is provided, the same JSONL records are written to the requested path after creating parent directories. Keep generated artifacts under `.build/opalcrypto-benchmarks/` unless a task explicitly needs a different local path.

## Comparison Workflow

Use benchmarks as a before/after workflow on the same machine. Run a baseline from the target base branch, run the same suite and filter from the task branch, then compare benchmark names and median average time. A performance win is not valid if the correctness tests fail, benchmark filters differ, metadata shows a different toolchain or machine class, or the result only appears in one noisy sample.

The shared-secret receiver-scan benchmarks are cryptographic workload proxies only. Opal Base owns reusable payment address policy, address derivation, transaction output matching, wallet state, and indexer integration.

### December 2026 comparison

The benchmark sources from `5d11c824` ran against the earlier library at `de795d73` and the updated library at `5d11c824`, with identical dependency pins. Each Release executable ran in five fresh processes, alternating which revision ran first in each pair. All runs used `--suite full --warmups 2 --samples 5` on an Apple M1 Max (macOS 27.3.1, Xcode 27.3, Swift 6.4.4, arm64). Each run started with nominal thermal state and Low Power Mode off.

Times below are medians of the five process medians in microseconds per operation. For batches, one operation includes the entire batch. Speedup divides the earlier time by the later time. The final column shows the range across the five individual pairs.

| Workload | Earlier (µs) | Later (µs) | Speedup | Paired range |
| --- | ---: | ---: | ---: | ---: |
| Base32 encode, 4 KiB | 4,818.135 | 28.245 | 170.59× | 168.32–176.14× |
| Base32 decode, 4 KiB | 3,304.953 | 29.755 | 111.07× | 109.01–114.14× |
| English word list, warm load and lookup | 582.960 | 0.081 | 7,207.88× | 6,334.25–8,098.34× |
| Mnemonic seed derivation | 3,942.688 | 1,939.091 | 2.03× | 1.99–2.04× |
| Schnorr, CPU, cached key, 8,192 records | 303,888.875 | 63,450.167 | 4.79× | 3.85–6.94× |
| Schnorr, Metal, cached key, 8,192 records | 126,687.375 | 25,569.625 | 4.95× | 4.91–5.10× |
| Schnorr, CPU, varying keys, 8,192 records | 493,715.459 | 75,293.584 | 6.56× | 5.52–9.52× |
| Schnorr, Metal, varying keys, 8,192 records | 139,435.000 | 28,735.334 | 4.85× | 4.74–5.05× |
| AES-256-GCM import and open, 16 KiB | 3.797 | 3.679 | 1.03× | 0.99–1.04× |

Across 164 workloads, 137 had at least a 2× median speedup and 136 doubled in every pair. The 4 KiB Base32 cases and the warm word-list lookup exceeded 100× in every pair. The warm lookup reuses previously converted public words. It excludes the initial load.

The 16 KiB AES import and open timings overlap. Keeping parsed ciphertexts costs space. On this arm64 build, Swift reported inline sizes of 40 bytes for an AES sealed box and 81 bytes for a communication ciphertext, up from 16 bytes each. These sizes exclude heap storage.

The [public verification qualification](metal-readiness.md#december-2026-recheck) compares forced CPU and Metal within the updated revision. The table above compares each backend to itself across revisions. Randomized fixtures can change between processes, including the generated phrase length used in the benchmark checksum.

## Metal Performance-Spike Workflow

Signing and fixture construction happen before timing. The serial and parallel CPU cases call the same internal Schnorr verifier without public per-record diagnostics. Parallel work uses ordered, uniformly balanced task-group chunks, no more workers than `activeProcessorCount`, and at least 128 records per task. The Metal result remains acceptable only when every output bit matches the serial Swift result.

Use the `hot` suite to measure the benchmark host independently of production routing. Capture five fresh cached-key processes. For each record count, compare `CPU parallel Schnorr verify` with `Metal Schnorr verify end-to-end`. The filter also selects earlier probes, which do not count toward the gate.

```bash
for run in 1 2 3 4 5; do
  swift run -c release OpalCryptoBenchmarks -- --suite hot --filter "(cached key," --warmups 2 --samples 5 --output ".build/opalcrypto-benchmarks/spike-gate-cached-run-${run}.jsonl"
done
```

After the cached-key gate passes, capture five fresh varying-key processes. Compare `CPU parallel Schnorr verify end-to-end` with `Metal Schnorr verify end-to-end`. Both start with raw public-key bytes and include parsing and table construction. The warm cases measure verification with prepared tables separately.

```bash
for run in 1 2 3 4 5; do
  swift run -c release OpalCryptoBenchmarks -- --suite hot --filter "(varying keys," --warmups 2 --samples 5 --output ".build/opalcrypto-benchmarks/spike-gate-varying-full-run-${run}.jsonl"
done
```

The spike gate requires every process to show at least 2x CPU/Metal end-to-end speedup at 8,192 records and Metal no slower than multicore Swift at 4,096 records. A 1,024 loss paired with a 4,096 win records the measured crossover only as greater than 1,024 and no higher than 4,096; it does not locate a more precise break-even point.

Keep JSONL and Instruments traces under `.build/opalcrypto-benchmarks/`. They are ignored local evidence and must not be committed. The exact July 2026 M1 Max results and decision are recorded in [metal-readiness.md](metal-readiness.md).

## Production Schnorr Batch Qualification

The public `OpalCrypto.Signature.Schnorr.VerificationBatch` runtime and its multicore Swift backend remain separate from the benchmark host, but both Metal paths load the same packaged shader library. The packaged production path passed its five-process gate on the exact M1 Max profile recorded in [metal-readiness.md](metal-readiness.md). Benchmark cases alone do not qualify `.automatic` to select Metal on any profile.

Run the focused API, CPU-operation and aggregate-diagnostics checks first.

```bash
sh scripts/validate.sh focused PublicAPISchnorrBatchVerificationValidator
sh scripts/validate.sh focused SchnorrBatchVerificationOperationValidator
sh scripts/validate.sh focused DiagnosticsIntegrationValidator
```

Then capture five fresh Release processes on the qualified profile. The `Production API` filter selects cached-key and varying-key cases that call `VerificationBatch` through `.cpu` and forced `.metal`. Signing and fixture generation remain outside timing.

```bash
for run in 1 2 3 4 5; do
  swift run -c release OpalCryptoBenchmarks -- --suite metal --filter "Production API" --warmups 2 --samples 5 --output ".build/opalcrypto-benchmarks/production-metal-qualified-run-${run}.jsonl"
done
```

Every process must show, for both input shapes, at least 2x CPU/Metal end-to-end throughput at 8,192 records and Metal no slower than CPU at 4,096. The run also fails qualification on any CPU/Metal result mismatch, command failure, fallback during forced `.metal`, or unbounded allocation. Host regression coverage belongs to the full Metal suite and `--validate-metal`. All five July 11, 2026 production-path processes passed on macOS with the exact `Apple M1 Max` device name and Apple GPU family 7. That profile is qualified; all other profiles remain unqualified.

The exclusive `--validate-metal` run is still required for arithmetic, shader, and generated-corpus differential coverage. It complements rather than replaces the production-API gate. Neither gate authorizes a README claim or a general Apple Silicon performance claim; [metal-readiness.md](metal-readiness.md) records the narrow evidence and release decision.

## RPA And Metal Decision Gate

Do not start production Metal implementation from the Opal Crypto proxy benchmark alone. First qualify an end-to-end Opal Base Cash Code restoration workload under its [RPA Historical Scan Benchmark Gate](https://github.com/58opals/OpalBase/blob/develop/docs/rpa-historical-scan-benchmark-gate.md). That gate owns the representative Fulcrum service, real restoration and production storage path, correctness, privacy, phase timing, and release-benchmark entry criteria. Crypto proxy timings do not satisfy it.

Measure the profile-compatible shared-point and child-key derivation used by that restoration path. Cash Code v1 retains opaque signing capabilities through `OpalCrypto.Secp256k1.deriveSharedPointXCoordinate(signingKey:publicKey:)` and explicit-chain-code child derivation; its consuming profile hashes `0x00 || x`. The legacy `deriveSharedSecrets(privateKey:publicKeys:)` operation returns SHA-256 of the compressed shared EC point and uses a different multiplication path. It is not interchangeable with the Cash Code profile, and its receiver-scan benchmark remains a generic cryptographic proxy.

Use the qualifying Opal Base benchmark and its dominance criterion to decide whether profile-compatible shared-point and child-key work justifies optimization. If that criterion is not met, prefer Opal Base batching, scan-window, persistence, or matching improvements before adding a GPU backend. If it is met at bulk historical restore scale, a Metal prototype may be justified as an optional Apple Silicon acceleration path for local historical catch-up, with the Swift CPU path remaining the portable fallback.

Any Metal path for receiver scanning is secret-bearing because it moves scan private-key scalar material into GPU work. It requires a separate security and product review covering buffer residency, command-buffer lifetime, memory clearing limits, debug capture exposure, device sharing, timing behavior, failure cleanup, and CPU fallback behavior before it can move beyond benchmark prototype status.
