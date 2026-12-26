// BatchExecutionMode.swift

import Foundation

enum BatchExecutionMode: Sendable, Equatable {
    case automatic
    case cpu
    case metal
}

/// Contiguous CPU work for public-key and shared-secret derivation.
struct BatchDerivationSchedule: Sendable {
    let taskCount: Int
    private let recordsPerTask: Int
    private let remainder: Int

    init?(totalCount: Int, forceParallel: Bool) {
        guard totalCount > 0 else { return nil }
        let targetCount: Int
        if forceParallel {
            // Preserve the forced parallel baseline used for comparisons.
            targetCount = max(2, 1 + (totalCount - 1) / 128)
        } else {
            guard totalCount >= 64 else { return nil }
            targetCount = totalCount / 16
        }

        let processorCount = ProcessInfo.processInfo.activeProcessorCount
        guard processorCount > 1 else { return nil }
        taskCount = min(processorCount, targetCount, totalCount)
        recordsPerTask = totalCount / taskCount
        remainder = totalCount % taskCount
    }

    func range(for taskIndex: Int) -> Range<Int> {
        let start = taskIndex * recordsPerTask + min(taskIndex, remainder)
        let count = recordsPerTask + (taskIndex < remainder ? 1 : 0)
        return start..<(start + count)
    }
}
