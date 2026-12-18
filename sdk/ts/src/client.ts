import { ProtocolError } from "./errors.ts";

export interface RetryOptions {
  maxAttempts?: number;
  baseDelayMs?: number;
  signal?: AbortSignal;
}

/**
 * Safe retry helper honoring ProtocolError.retryable and AbortSignal cancellation (Phase 7.2).
 */
export async function withSafeRetry<T>(
  operation: (attempt: number) => Promise<T>,
  options: RetryOptions = {},
): Promise<T> {
  const maxAttempts = Math.max(1, options.maxAttempts ?? 3);
  const baseDelayMs = options.baseDelayMs ?? 25;

  let lastErr: unknown;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    if (options.signal?.aborted) {
      throw new ProtocolError("CANCELLED", "operation cancelled by AbortSignal");
    }
    try {
      return await operation(attempt);
    } catch (err) {
      lastErr = err;
      const retryable = err instanceof ProtocolError ? err.retryable : false;
      if (!retryable || attempt === maxAttempts) {
        throw err;
      }
      if (options.signal?.aborted) {
        throw new ProtocolError("CANCELLED", "retry aborted");
      }
      await new Promise<void>((resolve, reject) => {
        const onAbort = () => {
          clearTimeout(timer);
          reject(new ProtocolError("CANCELLED", "retry aborted"));
        };
        const timer = setTimeout(() => {
          options.signal?.removeEventListener("abort", onAbort);
          resolve();
        }, baseDelayMs * attempt);
        options.signal?.addEventListener("abort", onAbort, { once: true });
      });
    }
  }
  throw lastErr;
}
