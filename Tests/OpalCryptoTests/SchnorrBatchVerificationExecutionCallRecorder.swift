// SchnorrBatchVerificationExecutionCallRecorder.swift

actor SchnorrBatchVerificationExecutionCallRecorder {
    private(set) var cpuRecordCounts: [Int] = []
    private(set) var metalRecordCounts: [Int] = []

    func recordCPUExecution(recordCount: Int) {
        cpuRecordCounts.append(recordCount)
    }

    func recordMetalExecution(recordCount: Int) {
        metalRecordCounts.append(recordCount)
    }
}
