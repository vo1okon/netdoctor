export interface LockEntry {
  value: unknown;
  expiresAt: number;
}

export interface CoalescedMutationOptions<T, R = unknown> {
  key: string;
  value: T;
  baseline: T;
  delayMs?: number;
  lockValue?: unknown;
  skipLock?: boolean;
  isEqual?: (a: T, b: T) => boolean;
  applyLocal: (val: T) => void;
  commit: (val: T) => Promise<R>;
  onSuccess?: (res: R, val: T) => void;
  onError?: (err: unknown, baseVal: T) => void;
}

function defaultEqual<T>(a: T, b: T): boolean {
  if (Object.is(a, b)) return true;
  try {
    return JSON.stringify(a) === JSON.stringify(b);
  } catch {
    return false;
  }
}

/**
 * Shared latest-wins + 180ms coalesce mutation manager.
 * Guarantees rapid clicks A -> B -> A:
 *  - update local UI instantaneously without disabling controls
 *  - cancel stale debounce timers and skip no-op commits
 *  - never let an out-of-order HTTP response overwrite newer optimistic state
 */
export class CoalescedMutationManager {
  private readonly locks = new Map<string, LockEntry>();
  private readonly seqs = new Map<string, number>();
  private readonly timers = new Map<string, number>();
  private readonly baselines = new Map<string, unknown>();
  private readonly inflight = new Map<string, { value: unknown; promise: Promise<unknown> }>();

  lock(key: string, value: unknown, ttlMs = 15000): void {
    this.locks.set(key, { value, expiresAt: Date.now() + ttlMs });
  }

  release(key: string, graceMs = 1200): void {
    const existing = this.locks.get(key);
    if (existing) {
      this.locks.set(key, { value: existing.value, expiresAt: Date.now() + graceMs });
    }
  }

  clear(key: string): void {
    this.locks.delete(key);
  }

  getActiveLock(key: string): LockEntry | undefined {
    const entry = this.locks.get(key);
    if (!entry) return undefined;
    if (Date.now() > entry.expiresAt) {
      this.locks.delete(key);
      return undefined;
    }
    return entry;
  }

  pruneExpired(): void {
    const now = Date.now();
    for (const [k, v] of this.locks.entries()) {
      if (now > v.expiresAt) this.locks.delete(k);
    }
  }

  overlayLocks<T extends Record<string, unknown>>(prefix: string, incoming: T): T {
    this.pruneExpired();
    let out: T | null = null;
    for (const [k, entry] of this.locks.entries()) {
      if (!k.startsWith(prefix)) continue;
      if (Date.now() > entry.expiresAt) {
        this.locks.delete(k);
        continue;
      }
      const field = k.slice(prefix.length);
      if (!out) out = { ...incoming };
      (out as Record<string, unknown>)[field] = entry.value;
    }
    return out ?? incoming;
  }

  run<T, R = unknown>(opts: CoalescedMutationOptions<T, R>): void {
    const {
      key,
      value,
      baseline,
      delayMs = 180,
      lockValue,
      skipLock = false,
      isEqual = defaultEqual,
      applyLocal,
      commit,
      onSuccess,
      onError,
    } = opts;

    const mySeq = (this.seqs.get(key) ?? 0) + 1;
    this.seqs.set(key, mySeq);

    const existingTimer = this.timers.get(key);
    if (existingTimer !== undefined) {
      window.clearTimeout(existingTimer);
      this.timers.delete(key);
    }

    if (!this.baselines.has(key)) {
      this.baselines.set(key, baseline);
    }

    if (!skipLock) {
      this.lock(key, lockValue !== undefined ? lockValue : value);
    }
    applyLocal(value);

    const tid = window.setTimeout(() => {
      this.timers.delete(key);
      if (this.seqs.get(key) !== mySeq) return;

      const pending = this.inflight.get(key);
      const baseVal = (pending ? pending.value : this.baselines.get(key)) as T;
      if (isEqual(value, baseVal)) {
        if (!pending) {
          this.baselines.delete(key);
          if (!skipLock) this.clear(key);
        }
        return;
      }

      // Serialize behind any in-flight commit so A -> B -> A is sent as B then A.
      const run = (pending ? pending.promise.catch(() => undefined) : Promise.resolve()).then(() => commit(value));
      const entry = { value, promise: run };
      this.inflight.set(key, entry);
      void run
        .then((res) => {
          if (this.inflight.get(key) === entry) this.inflight.delete(key);
          if (this.seqs.get(key) !== mySeq) {
            this.baselines.set(key, value);
            return;
          }
          this.baselines.delete(key);
          if (!skipLock) this.release(key, 1200);
          onSuccess?.(res, value);
        })
        .catch((err: unknown) => {
          if (this.inflight.get(key) === entry) this.inflight.delete(key);
          if (this.seqs.get(key) !== mySeq) return;
          this.baselines.delete(key);
          if (!skipLock) this.clear(key);
          applyLocal(baseVal);
          onError?.(err, baseVal);
        });
    }, delayMs);
    this.timers.set(key, tid);
  }

  dispose(): void {
    for (const tid of this.timers.values()) {
      window.clearTimeout(tid);
    }
    this.timers.clear();
  }
}
