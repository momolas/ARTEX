import { t } from "@/i18n";
import { clearSession, getCsrfToken } from "@/lib/auth";

export function getToken(): string | null {
  return null;
}

// ApiError is what http() throws for a non-2xx response: the message is the
// server's {error} (or "METHOD path: status"), and status lets callers tell
// failures apart.
export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

// ForbiddenError is thrown for a 403: the session is valid but may not do this.
// It is an ApiError with status 403, so existing status checks keep working,
// and its message is ready to show in a toast.
export class ForbiddenError extends ApiError {
  constructor(message: string) {
    super(message, 403);
    this.name = "ForbiddenError";
  }
}

// errorMessage returns the server's {error} text, or fallback for an empty or
// non-JSON error response.
export async function errorMessage(r: Response, fallback: string): Promise<string> {
  try {
    const payload = (await r.json()) as { error?: unknown };
    if (typeof payload.error === "string" && payload.error.trim()) return payload.error.trim();
  } catch {
    // Keep the fallback.
  }
  return fallback;
}

function isMutatingMethod(method: string | undefined): boolean {
  const m = (method ?? "GET").toUpperCase();
  return m !== "GET" && m !== "HEAD" && m !== "OPTIONS";
}

// apiFetch sends a request to /api<path> using the browser's HttpOnly session
// cookie and X-CSRF-Token header on state-changing requests.
export async function apiFetch(path: string, init?: RequestInit): Promise<Response> {
  const csrf = isMutatingMethod(init?.method) ? getCsrfToken() : null;
  const r = await fetch(`/api${path}`, {
    ...init,
    credentials: "same-origin",
    redirect: "error",
    headers: {
      ...(csrf ? { "X-CSRF-Token": csrf } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  if (r.status === 401) {
    // /auth/login answers 401 for bad credentials; /auth/me on auth pages checks state.
    if (
      path === "/auth/login" ||
      (path === "/auth/me" &&
        typeof window !== "undefined" &&
        (window.location.pathname === "/login" || window.location.pathname === "/setup"))
    ) {
      throw new ApiError(await errorMessage(r, t("Unauthorized")), 401);
    }
    clearSession();
    throw new Error(t("Unauthorized"));
  }
  if (r.status === 403) {
    throw new ForbiddenError(await errorMessage(r, `${init?.method ?? "GET"} ${path}: ${r.status}`));
  }
  return r;
}

// signOut revokes the server session (POST /api/auth/logout), then drops
// client state and goes to /login.
const SIGN_OUT_TIMEOUT_MS = 5000;

export async function signOut(): Promise<void> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), SIGN_OUT_TIMEOUT_MS);
  try {
    await apiFetch("/auth/logout", { method: "POST", signal: ctl.signal });
  } catch {
    // Ignored, see above.
  } finally {
    clearTimeout(timer);
  }
  clearSession();
}
