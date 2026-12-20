// SchnorrBatchVerificationExecutionValidator~InjectedFailures.swift

import Testing
@testable import OpalCrypto

extension SchnorrBatchVerificationExecutionValidator {
    @Test("Automatic execution retries the whole batch after an injected Metal failure")
    func recoverFromInjectedMetalFailureClasses() async throws {
        let fixture = try SchnorrBatchVerificationExecutionFixture
            .makeInput(recordCount: 6)

        for injectedError in injectedMetalFailureClasses {
            let recorder = SchnorrBatchVerificationExecutionCallRecorder()
            let backendClient = SchnorrBatchVerificationExecutionFixture
                .makeMetalSelectedBackendClient(
                    recorder: recorder,
                    cpuResults: fixture.expectedResults
                ) { _, _ in
                    throw injectedError
                }

            let results = try await SchnorrBatchVerificationOperation.verify(
                input: fixture.input,
                policy: .automatic,
                backendClient: backendClient
            )

            #expect(results == fixture.expectedResults)
            #expect(await recorder.metalRecordCounts == [6])
            #expect(await recorder.cpuRecordCounts == [6])
        }
    }

    @Test("Forced Metal maps injected failures without fallback")
    func mapInjectedForcedMetalFailureClassesWithoutFallback() async throws {
        let fixture = try SchnorrBatchVerificationExecutionFixture
            .makeInput(recordCount: 6)

        for injectedError in injectedMetalFailureClasses {
            let recorder = SchnorrBatchVerificationExecutionCallRecorder()
            let backendClient = SchnorrBatchVerificationExecutionFixture
                .makeMetalSelectedBackendClient(
                    recorder: recorder,
                    cpuResults: fixture.expectedResults
                ) { _, _ in
                    throw injectedError
                }
            let expectedError: OpalCrypto.Signature.Schnorr.VerificationBatch.Error
                = switch injectedError {
                case .unavailable, .uncertifiedDevice:
                    .executionUnavailable(policy: .metal)
                default:
                    .executionFailed(policy: .metal)
                }

            await #expect(throws: expectedError) {
                _ = try await SchnorrBatchVerificationOperation.verify(
                    input: fixture.input,
                    policy: .metal,
                    backendClient: backendClient
                )
            }

            #expect(await recorder.metalRecordCounts == [6])
            #expect(await recorder.cpuRecordCounts.isEmpty)
        }
    }

    private var injectedMetalFailureClasses: [MetalSchnorrBatchVerificationError] {
        [
            .unavailable,
            .uncertifiedDevice,
            .shaderLibraryUnavailable,
            .pipelineCreationFailed,
            .bufferAllocationFailed,
            .commandFailed,
            .invalidOutput
        ]
    }
}
