import { expect, jest, test } from "bun:test"
import { WorkerDiagnosticWindow } from "../src/vault/worker-diagnostic"

test("worker diagnostics sample request lag only during the first minute and stop on lock", () => {
  const read = jest.fn(() => ({ durableWaitMs: 7 }))
  const window = new WorkerDiagnosticWindow()
  window.start(1_000)
  expect(window.sample(1_100, read, 1_350)).toEqual({ durableWaitMs: 7, workerStallMs: 250 })
  expect(window.sample(2_000, read, 1_000 + 60_000)).toBeUndefined()
  expect(read).toHaveBeenCalledTimes(1)
  window.start(100_000)
  window.stop()
  expect(window.sample(100_100, read, 100_200)).toBeUndefined()
  expect(read).toHaveBeenCalledTimes(1)
})
