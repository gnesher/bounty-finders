import { AppStore } from "./store.ts";

const HEARTBEAT_INTERVAL_MS = 30_000;

export function keepWorkerHeartbeatAlive(
  store: AppStore,
  workerId: string,
  workerType: string,
  currentJobId: number | null,
  capabilities: string[],
  leaseToken: string | null = null,
  leaseSeconds = 0,
  intervalMs = HEARTBEAT_INTERVAL_MS
): () => void {
  store.recordWorkerHeartbeat(workerId, workerType, currentJobId, capabilities);
  if (currentJobId !== null && leaseToken && leaseSeconds > 0) {
    store.renewJobLease(currentJobId, workerId, leaseToken, leaseSeconds);
  }

  const timer = setInterval(() => {
    try {
      store.recordWorkerHeartbeat(workerId, workerType, currentJobId, capabilities);
      if (currentJobId !== null && leaseToken && leaseSeconds > 0) {
        store.renewJobLease(currentJobId, workerId, leaseToken, leaseSeconds);
      }
    } catch (error) {
      console.error(
        error instanceof Error ? `Failed to record heartbeat for ${workerId}: ${error.message}` : String(error)
      );
    }
  }, intervalMs);

  timer.unref();
  return () => {
    clearInterval(timer);
  };
}
