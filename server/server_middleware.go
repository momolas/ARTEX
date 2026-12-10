package server

import (
	"encoding/json"
	"errors"

	"log"
	"net"
	"net/http"
	"net/netip"

	"os"

	"strconv"
	"strings"

	"syscall"

	"github.com/Autumn-27/artex/config"
)

// --- utils ---

// cors answers browser preflight only for the console's own origin, plus the
// loopback console that `next dev` serves on another port. The API previously
// sent Access-Control-Allow-Origin: * on every response; with no
// Allow-Credentials and a Content-Type-only allow-list that could not grant a
// cross-origin session, but it was still the wrong default for an authenticated
// API. The loopback exception only reflects a loopback Origin against a
// loopback target, so a remote page cannot read the API through it.
var errProxyAddrBlocked = errors.New("proxy address is not allowed")

func allowPrivateGlobalProxy() bool {
	v := strings.TrimSpace(os.Getenv("ARTEX_PROXY_ALLOW_PRIVATE"))
	return v == "1" || strings.EqualFold(v, "true")
}

func isCloudMetadataAddr(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	switch addr.String() {
	case "169.254.169.254", "168.63.129.16", "100.100.100.200", "fd00:ec2::254", "fd20:ce::254":
		return true
	}
	return false
}

func (s *Server) globalProxyDialControl(allowPriv bool, _, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errProxyAddrBlocked
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return errProxyAddrBlocked
	}
	addr = addr.Unmap().WithZone("")
	if isCloudMetadataAddr(addr) {
		return errProxyAddrBlocked
	}
	if v4, ok := modelEmbeddedIPv4(addr); ok && isCloudMetadataAddr(v4) {
		return errProxyAddrBlocked
	}
	if s.isBlockedModelAddr(addr, allowPriv) {
		return errProxyAddrBlocked
	}
	return nil
}

func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		allowed := origin != "" && (s.originMatchesRequest(r) || loopbackOrigin(r))
		if origin != "" {
			w.Header().Add("Vary", "Origin")
		}
		if allowed {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, Last-Event-ID, X-CSRF-Token")
			if r.Method == http.MethodOptions {
				w.WriteHeader(204)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func writeInternalErr(w http.ResponseWriter, op string, err error) {
	if err != nil {
		log.Printf("[api] %s: %s", op, config.Redact(err.Error()))
	}
	writeErr(w, http.StatusInternalServerError, "internal server error")
}

func atoiDefault(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return d
}
