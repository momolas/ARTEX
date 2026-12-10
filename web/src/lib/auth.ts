const TOKEN_KEY = "artex_token";
const CSRF_COOKIE = "artex_csrf";
const COOKIE_MAX_AGE = 7 * 24 * 60 * 60; // 7 days (seconds)

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
  company_ids?: number[];
  unrestricted?: boolean;
}

const MOCK_USER: CurrentUser = {
  id: "1",
  name: "ARTEX",
  username: "ARTEX",
  email: "",
  avatar: "",
  role: "admin",
  company_ids: [],
  unrestricted: true,
};

let currentUser: CurrentUser | null = null;
const listeners = new Set<() => void>();

function notifyListeners(): void {
  for (const fn of listeners) fn();
}

function purgeLegacyLocalToken(): void {
  try {
    if (typeof localStorage !== "undefined") {
      localStorage.removeItem(TOKEN_KEY);
    }
  } catch {
    // Ignore storage access failures.
  }
}

// clearTokenCookie expires the route-guard cookie with the same attributes
// setToken uses, so every path that ends a session leaves no cookie behind.
function clearTokenCookie(): void {
  if (typeof document === "undefined" || typeof window === "undefined") return;
  const secure = window.location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `${TOKEN_KEY}=; path=/; max-age=0; SameSite=Lax${secure}`;
}

// getCsrfToken reads the double-submit artex_csrf cookie set by the backend.
export function getCsrfToken(): string | null {
  if (typeof document === "undefined") return null;
  for (const part of document.cookie.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    const k = part.slice(0, eq).trim();
    if (k === CSRF_COOKIE) {
      const raw = part.slice(eq + 1).trim();
      try {
        return raw ? decodeURIComponent(raw) : null;
      } catch {
        return raw || null;
      }
    }
  }
  return null;
}

// clearSession ends the session after the API answered 401: it drops in-memory
// user state, wipes any legacy localStorage token, expires the route-guard
// cookie, and sends the browser to /login.
export function clearSession(): void {
  if (typeof window === "undefined") return;
  currentUser = null;
  notifyListeners();
  purgeLegacyLocalToken();
  clearTokenCookie();
  window.location.href = "/login";
}

export const auth = {
  getToken(): string | null {
    if (typeof window === "undefined") return null;
    if (typeof process !== "undefined" && process.env?.NEXT_PUBLIC_MOCK === "1") {
      return "mock-demo";
    }
    return null;
  },

  // Writes only the non-secret route-guard marker cookie; session JWTs live
  // solely in the backend-issued HttpOnly artex_session cookie.
  setToken(_token?: string): void {
    purgeLegacyLocalToken();
    if (typeof document === "undefined" || typeof window === "undefined") return;
    const secure = window.location.protocol === "https:" ? "; Secure" : "";
    document.cookie = `${TOKEN_KEY}=1; path=/; max-age=${COOKIE_MAX_AGE}; SameSite=Lax${secure}`;
  },

  clearToken(): void {
    currentUser = null;
    notifyListeners();
    purgeLegacyLocalToken();
    clearTokenCookie();
  },

  setCurrentUser(user: Partial<CurrentUser> & { username?: string }): void {
    purgeLegacyLocalToken();
    const username = user.username ?? "ARTEX";
    currentUser = {
      id: String(user.id ?? "1"),
      name: user.name || username,
      username,
      email: user.email ?? "",
      avatar: user.avatar ?? "",
      role: user.role ?? "operator",
      company_ids: user.company_ids ?? [],
      unrestricted: user.unrestricted ?? user.role === "admin",
    };
    notifyListeners();
  },

  getCurrentUser(): CurrentUser | null {
    if (currentUser) return currentUser;
    if (typeof process !== "undefined" && process.env?.NEXT_PUBLIC_MOCK === "1") {
      return MOCK_USER;
    }
    return null;
  },

  subscribe(fn: () => void): () => void {
    listeners.add(fn);
    return () => listeners.delete(fn);
  },
};
