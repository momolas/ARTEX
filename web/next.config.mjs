import { fileURLToPath } from "node:url";

// Static export: `NEXT_EXPORT=1 next build` produces a pure static directory at web/out,
// ready to drop into an nginx web root. Dev (next dev) leaves the variable unset, keeping the /api reverse proxy and hot reload.
const isExport = process.env.NEXT_EXPORT === "1";
// Vercel demo: the whole site runs on mock, no backend, no /api reverse proxy needed.
const isMock = process.env.NEXT_PUBLIC_MOCK === "1";

// Allowed dev origins default to loopback hosts; set comma-separated ARTEX_DEV_ALLOWED_ORIGINS
// when exposing `next dev` to a trusted remote browser.
const devAllowedOrigins = process.env.ARTEX_DEV_ALLOWED_ORIGINS
  ? process.env.ARTEX_DEV_ALLOWED_ORIGINS.split(",")
      .map((s) => s.trim())
      .filter(Boolean)
  : ["localhost", "127.0.0.1", "[::1]"];

function getModeConfig() {
  if (isExport) {
    return {
      // Pure static export: no Node runtime; images unoptimized; each route emits <route>/index.html.
      output: "export",
      images: { unoptimized: true },
      trailingSlash: true,
    };
  }
  if (isMock) {
    return {
      // Vercel mock demo: no backend, no /api reverse proxy needed.
      images: { unoptimized: true },
    };
  }
  return {
    // Dev: reverse-proxy /api/* to the Go backend (default :8787, override with AUTOPENTEST_API).
    async rewrites() {
      const backend = process.env.AUTOPENTEST_API ?? "http://localhost:8787";
      return [{ source: "/api/:path*", destination: `${backend}/api/:path*` }];
    },
  };
}

/** @type {import('next').NextConfig} */
const nextConfig = {
  // Prevent a parent directory's lockfile from affecting root inference and asset path generation.
  turbopack: {
    root: fileURLToPath(new URL(".", import.meta.url)),
    ...(!isMock
      ? {
          resolveAlias: {
            "@/lib/mock/handler": "./src/lib/mock/handler.disabled.ts",
          },
        }
      : {}),
  },
  reactCompiler: true,
  allowedDevOrigins: devAllowedOrigins,
  compiler: {
    removeConsole: process.env.NODE_ENV === "production",
  },
  ...getModeConfig(),
};

export default nextConfig;
