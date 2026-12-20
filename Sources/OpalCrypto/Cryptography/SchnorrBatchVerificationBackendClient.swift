// SchnorrBatchVerificationBackendClient.swift

struct SchnorrBatchVerificationBackendClient: Sendable {
    typealias BackendSelection = @Sendable (
        _ recordCount: Int,
        _ policy: OpalCrypto.BatchExecutionPolicy
    ) async -> SchnorrBatchVerificationBackend

    typealias BackendExecution = @Sendable (
        _ input: SchnorrBatchVerificationInput,
        _ initialCPUPreparationDuration: Duration?
    ) async throws -> SchnorrBatchVerificationExecutionResult

    let selectBackend: BackendSelection
    let executeUsingCPU: BackendExecution
    let executeUsingMetal: BackendExecution

    static let live = Self(
        selectBackend: SchnorrBatchVerificationOperation.selectBackend,
        executeUsingCPU: SchnorrBatchVerificationOperation.executeUsingCPU,
        executeUsingMetal: SchnorrBatchVerificationOperation.executeUsingMetal
    )
}
