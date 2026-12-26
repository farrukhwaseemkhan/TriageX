export class ApiError extends Error {
  public readonly status: number;
  public readonly code?: string;

  constructor(message: string, status: number, code?: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

/**
 * Single HTTP client class for the browser (Fix 9 & 13).
 * Holds the bearer token strictly in JS memory (never localStorage/sessionStorage),
 * attaches a per-request ID, applies timeouts, and retries safe GETs once with jitter.
 */
export class ApiClient {
  private memoryToken: string | null = null;
  private readonly defaultTimeoutMs: number;

  constructor(defaultTimeoutMs = 15_000) {
    this.defaultTimeoutMs = defaultTimeoutMs;
  }

  public setSessionToken(token: string | null): void {
    this.memoryToken = token;
  }

  public getSessionToken(): string | null {
    return this.memoryToken;
  }

  private createRequestId(): string {
    if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
      return crypto.randomUUID();
    }
    return `req-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
  }

  private isSafeRetryMethod(method?: string): boolean {
    const m = (method ?? 'GET').toUpperCase();
    return m === 'GET' || m === 'HEAD';
  }

  public async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const maxAttempts = this.isSafeRetryMethod(init.method) ? 2 : 1;
    let lastError: unknown;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), this.defaultTimeoutMs);
      try {
        const headers = new Headers(init.headers);
        headers.set('X-Request-Id', this.createRequestId());
        if (init.body && !headers.has('Content-Type')) {
          headers.set('Content-Type', 'application/json');
        }
        if (this.memoryToken && !headers.has('Authorization')) {
          headers.set('Authorization', `Bearer ${this.memoryToken}`);
        }

        const res = await fetch(path, {
          ...init,
          headers,
          credentials: 'include',
          signal: init.signal ?? controller.signal,
        });

        if (res.status === 204) {
          return undefined as T;
        }

        const contentType = res.headers.get('content-type') || '';
        if (
          contentType.includes('text/csv') ||
          contentType.includes('application/pdf') ||
          contentType.includes('application/octet-stream')
        ) {
          if (!res.ok) {
            throw new ApiError('Download failed.', res.status);
          }
          return (await res.blob()) as unknown as T;
        }

        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          const msg = data.error || data.message || 'Something went wrong. Please try again.';
          throw new ApiError(msg, res.status, data.code);
        }
        return data as T;
      } catch (err) {
        lastError = err;
        if (err instanceof ApiError || attempt >= maxAttempts) {
          if (err instanceof ApiError) throw err;
          throw new ApiError('Connection timed out or failed. Please try again.', 0);
        }
        const jitter = 150 + Math.floor(Math.random() * 250);
        await new Promise((resolve) => setTimeout(resolve, jitter));
      } finally {
        clearTimeout(timeoutId);
      }
    }

    throw lastError instanceof ApiError ? lastError : new ApiError('Request could not be completed.', 0);
  }
}

export const apiClient = new ApiClient();

// Backward-compatible exports
export const setMemorySessionToken = (token: string | null): void => apiClient.setSessionToken(token);
export const getMemorySessionToken = (): string | null => apiClient.getSessionToken();
export const apiFetch = <T>(path: string, init: RequestInit = {}): Promise<T> => apiClient.request<T>(path, init);
