// SchnorrBatchVerificationExecutionValidator~CancellationAndChunking.swift

import Testing
@testable import OpalCrypto

extension SchnorrBatchVerificationExecutionValidator {
    @Test("Cancellation wins over a completed or failed backend operation", arguments: [true, false])
    func discardBackendOutcomeAfterCancellation(backendSucceeds: Bool) async throws {
        let fixture = try SchnorrBatchVerificationExecutionFixture.makeInput(recordCount: 6)
        let recorder = SchnorrBatchVerificationExecutionCallRecorder()
        let backendClient = SchnorrBatchVerificationExecutionFixture
            .makeMetalSelectedBackendClient(
                recorder: recorder,
                cpuResults: fixture.expectedResults
            ) { _, _ in
                withUnsafeCurrentTask { $0?.cancel() }
                guard backendSucceeds else {
                    throw MetalSchnorrBatchVerificationError.commandFailed
                }
                return SchnorrBatchVerificationExecutionResult(
                    results: fixture.expectedResults,
                    backend: .metal,
                    chunkCount: 1,
                    cpuPreparationDuration: nil,
                    gpuExecutionDuration: nil,
                    readbackDuration: nil
                )
            }
        let verification = Task {
            try await SchnorrBatchVerificationOperation.verify(
                input: fixture.input,
                policy: .metal,
                backendClient: backendClient
            )
        }

        await #expect(throws: CancellationError.self) {
            try await verification.value
        }
        #expect(await recorder.metalRecordCounts == [6])
        #expect(await recorder.cpuRecordCounts.isEmpty)
    }

    @Test("Metal cancellation passes through without CPU fallback")
    func propagateMetalCancellationWithoutCPUFallback() async throws {
        let fixture = try SchnorrBatchVerificationExecutionFixture
            .makeInput(recordCount: 6)
        let recorder = SchnorrBatchVerificationExecutionCallRecorder()
        let backendClient = SchnorrBatchVerificationExecutionFixture
            .makeMetalSelectedBackendClient(
                recorder: recorder,
                cpuResults: fixture.expectedResults
            ) { _, _ in
                throw CancellationError()
            }

        do {
            _ = try await SchnorrBatchVerificationOperation.verify(
                input: fixture.input,
                policy: .automatic,
                backendClient: backendClient
            )
            Issue.record("Expected Metal cancellation to pass through.")
        } catch is CancellationError {
            // Expected.
        } catch {
            Issue.record("Unexpected error type: \(error)")
        }

        #expect(await recorder.metalRecordCounts == [6])
        #expect(await recorder.cpuRecordCounts.isEmpty)
    }
}
