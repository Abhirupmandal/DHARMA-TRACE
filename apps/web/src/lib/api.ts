const API_BASE = (process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000").replace(/\/$/, "");
export const API_PREFIX = `${API_BASE}/api/v1`;

export class ApiError extends Error {
  status: number;
  code: string;
  details?: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

function readCookie(name: string): string | null {
  if (typeof document === "undefined") return null;
  const prefix = `${name}=`;
  for (const part of document.cookie.split(";")) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) {
      return decodeURIComponent(trimmed.slice(prefix.length));
    }
  }
  return null;
}

interface RequestOptions {
  method?: "GET" | "POST" | "PATCH" | "DELETE";
  body?: unknown;
  formData?: FormData;
  signal?: AbortSignal;
  retryOnUnauthorized?: boolean;
  csrf?: boolean;
}

let refreshInFlight: Promise<boolean> | null = null;

export async function refreshSession(): Promise<boolean> {
  if (!refreshInFlight) {
    refreshInFlight = (async () => {
      const csrf = readCookie("dharma_csrf");
      const response = await fetch(`${API_PREFIX}/auth/refresh`, {
        method: "POST",
        credentials: "include",
        cache: "no-store",
        headers: csrf ? { "X-CSRF-Token": csrf } : undefined,
      });
      return response.ok;
    })()
      .catch(() => false)
      .finally(() => {
        refreshInFlight = null;
      });
  }
  return refreshInFlight;
}

const NO_REFRESH_PATHS = [
  "/auth/login",
  "/auth/register-organization",
  "/auth/mfa/verify",
  "/auth/refresh",
  "/auth/accept-invitation",
];

export async function apiFetch<T>(path: string, options: RequestOptions = {}, canRetry = true): Promise<T> {
  const method = options.method ?? "GET";
  const headers = new Headers({ Accept: "application/json" });

  let requestBody: BodyInit | undefined;
  if (options.formData !== undefined) {
    requestBody = options.formData;
  } else if (options.body !== undefined) {
    headers.set("Content-Type", "application/json");
    requestBody = JSON.stringify(options.body);
  }
  if (method !== "GET" && options.csrf !== false) {
    const csrf = readCookie("dharma_csrf");
    if (csrf) headers.set("X-CSRF-Token", csrf);
  }

  let response: Response;
  try {
    response = await fetch(`${API_PREFIX}${path}`, {
      method,
      credentials: "include",
      cache: "no-store",
      headers,
      body: requestBody,
      signal: options.signal,
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") throw error;
    throw new ApiError(0, "network.unreachable", "Cannot reach the DHARMA TRACE API. Check that the service is running.");
  }

  const skipRefresh = NO_REFRESH_PATHS.some((prefix) => path === prefix || path.startsWith(`${prefix}?`));
  if (response.status === 401 && canRetry && options.retryOnUnauthorized !== false && !skipRefresh) {
    const refreshed = await refreshSession();
    if (refreshed) {
      return apiFetch<T>(path, options, false);
    }
  }

  const text = await response.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }

  if (!response.ok) {
    const envelope = data as { error?: { code?: string; message?: string; details?: unknown } } | null;
    throw new ApiError(
      response.status,
      envelope?.error?.code ?? "request.failed",
      envelope?.error?.message ?? "The request could not be completed.",
      envelope?.error?.details,
    );
  }

  return data as T;
}
