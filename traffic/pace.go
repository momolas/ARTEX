package traffic

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/egress"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// paceWaitMax bounds the pacing wait of one request. Past it the request is
// sent unpaced: pacing never blocks a command indefinitely.
const paceWaitMax = 30 * time.Second

// Requestheaders runs for every request the proxy sees: the CONNECT that opens
// a tunnel, each request inside an intercepted tunnel, and each plain-HTTP
// request. The recording proxy takes no credentials, so a Proxy-Authorization
// header is only ever meant for it (clients send the proxy URL's userinfo
// there): it is dropped here, before anything is forwarded, and never reaches
// the target or the recording. When it carries the pace marker
// (egress.PaceUser), the client connection is marked; every request on it,
// including those inside its tunnel, is then paced by the current noise
// profile before it goes upstream. Unmarked connections are not paced here.
// A plain-HTTP request for another host than the client connection's upstream
// connection is sent on a connection of its own (otherUpstream).
func isAllowedProxyClient(addr net.Addr) bool {
	if isLoopbackRemote(addr) {
		return true
	}
	v := strings.TrimSpace(os.Getenv("ARTEX_PROXY_ALLOW_REMOTE"))
	if v == "1" || strings.EqualFold(v, "true") {
		return true
	}
	rawCIDRs := strings.TrimSpace(os.Getenv("ARTEX_PROXY_ALLOW_CIDRS"))
	if rawCIDRs == "" {
		return false
	}
	ip, ok := remoteIPAddr(addr)
	if !ok {
		return false
	}
	for _, part := range strings.Split(rawCIDRs, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(part); err == nil && pfx.Contains(ip) {
			return true
		}
	}
	return false
}

func remoteIPAddr(addr net.Addr) (netip.Addr, bool) {
	if addr == nil {
		return netip.Addr{}, false
	}
	var rawIP net.IP
	if tcpa, ok := addr.(*net.TCPAddr); ok {
		rawIP = tcpa.IP
	} else {
		h, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			h = addr.String()
		}
		rawIP = net.ParseIP(strings.Trim(h, "[]"))
	}
	if rawIP == nil {
		return netip.Addr{}, false
	}
	parsed, ok := netip.AddrFromSlice(rawIP)
	if !ok {
		return netip.Addr{}, false
	}
	return parsed.Unmap(), true
}

func (s *sink) ClientConnected(c *mproxy.ClientConn) {
	if c == nil || c.Conn == nil {
		return
	}
	if !isAllowedProxyClient(c.Conn.RemoteAddr()) {
		slog.Warn("[traffic] refused non-allowed HTTP proxy client", "remote", c.Conn.RemoteAddr().String())
		_ = c.Conn.Close()
	}
}

func (s *sink) Requestheaders(f *mproxy.Flow) {
	if f.Request == nil || f.ConnContext == nil || f.ConnContext.ClientConn == nil {
		return
	}
	if f.ConnContext.ClientConn.Conn != nil && !isAllowedProxyClient(f.ConnContext.ClientConn.Conn.RemoteAddr()) {
		f.Response = &mproxy.Response{
			StatusCode: http.StatusForbidden,
			Body:       []byte("proxy access denied"),
		}
		return
	}
	id := f.ConnContext.ClientConn.Id
	if egress.IsPaceMarker(f.Request.Header.Get("Proxy-Authorization")) {
		s.paced.Store(id, struct{}{})
	}
	f.Request.Header.Del("Proxy-Authorization")
	if f.Request.Method == http.MethodConnect || f.Request.URL == nil {
		return
	}
	if otherUpstream(f) {
		f.UseSeparateClient = true
	}
	if _, marked := s.paced.Load(id); marked {
		pace(f)
	}
}

// otherUpstream reports whether a plain-HTTP request names another host:port
// than the upstream connection go-mitmproxy keeps for its client connection.
// go-mitmproxy (v1.9.2) dials that connection for the host of the first
// plain-HTTP request and sends every later request of the client connection
// over it, unless an addon rewrote the URL. A keep-alive client (Go, curl)
// shares one proxy connection across plain-HTTP hosts, so a request for host
// b, with b's Cookie and Authorization headers, was delivered to host a. Such
// a request takes go-mitmproxy's separate client instead, which dials the
// request's own host through the same upstream proxy setting. Requests inside
// an intercepted TLS tunnel are left alone: the tunnel names its server.
func otherUpstream(f *mproxy.Flow) bool {
	cc := f.ConnContext
	if cc.ServerConn == nil || cc.ClientConn.Tls || !strings.EqualFold(f.Request.URL.Scheme, "http") {
		return false
	}
	port := f.Request.URL.Port()
	if port == "" {
		port = "80"
	}
	return !strings.EqualFold(net.JoinHostPort(f.Request.URL.Hostname(), port), cc.ServerConn.Address)
}

// ClientDisconnected forgets a closed connection's mark, and asks for a sweep
// of the request snapshots its flows may have left (rewrite_flow.go).
func (s *sink) ClientDisconnected(c *mproxy.ClientConn) {
	if c != nil {
		s.paced.Delete(c.Id)
	}
	if s.t != nil {
		s.t.snaps.requestSweep()
	}
}

// pace waits for the request's host under the current noise profile, bounded
// by paceWaitMax and by the request's own context. Off returns at once.
func pace(f *mproxy.Flow) {
	ctx := context.Background()
	if raw := f.Request.Raw(); raw != nil {
		ctx = raw.Context()
	}
	ctx, cancel := context.WithTimeout(ctx, paceWaitMax)
	defer cancel()
	host := egress.HostKey(f.Request.URL)
	if err := egress.Wait(ctx, host); err != nil {
		slog.Warn("[traffic] pacing request stopped waiting, sending unpaced", "host", host, "err", err)
	}
}
