package sandbox

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestKillWorkerByProcScanFailsOnNon200AndRunning(t *testing.T) {
	for _, tc := range []struct {
		name       string
		startCode  int
		inspectRes string
		inspectSt  int
	}{
		{"start_500", http.StatusInternalServerError, `{"Running":false,"ExitCode":0}`, http.StatusOK},
		{"inspect_404", http.StatusOK, `{"message":"no such exec"}`, http.StatusNotFound},
		{"still_running", http.StatusOK, `{"Running":true,"ExitCode":0}`, http.StatusOK},
		{"missing_exit_code", http.StatusOK, `{"Running":false}`, http.StatusOK},
		{"nonzero_exit", http.StatusOK, `{"Running":false,"ExitCode":1}`, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := NewDockerBackend(DockerConfig{WorkspaceRoot: t.TempDir(), AuditRoot: t.TempDir()})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "POST /containers/w1/exec":
					_ = json.NewEncoder(w).Encode(map[string]string{"Id": "e1"})
				case "POST /exec/e1/start":
					w.WriteHeader(tc.startCode)
				case "GET /exec/e1/json":
					w.WriteHeader(tc.inspectSt)
					_, _ = w.Write([]byte(tc.inspectRes))
				}
			}))
			defer srv.Close()
			tr := b.http.Transport.(*http.Transport)
			tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
			}
			defer tr.CloseIdleConnections()

			if err := b.killWorkerByProcScan(context.Background(), "w1"); err == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
		})
	}
}

func TestResolveHostRootRaceFree(t *testing.T) {
	b := NewDockerBackend(DockerConfig{
		WorkspaceRoot:     "/app/data/tasks",
		HostWorkspaceRoot: "./data/tasks",
		AuditRoot:         "/app/data/egress-audit",
		HostAuditRoot:     "./data/egress-audit",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Mounts": []map[string]string{
				{"Source": "/host/tasks", "Destination": "/app/data/tasks"},
				{"Source": "/host/audit", "Destination": "/app/data/egress-audit"},
			},
		})
	}))
	defer srv.Close()
	tr := b.http.Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	defer tr.CloseIdleConnections()

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := b.resolveHostWorkspaceRoot(context.Background()); got != "/host/tasks" {
				t.Errorf("workspace root = %q, want /host/tasks", got)
			}
			if got := b.resolveHostAuditRoot(context.Background()); got != "/host/audit" {
				t.Errorf("audit root = %q, want /host/audit", got)
			}
		}()
	}
	wg.Wait()
}

func TestHandleExecRejectsUnknownFieldsAndTrailingJSON(t *testing.T) {
	rs, err := NewRunnerServer("tok", "v1", &fakeBackend{})
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{"argv":["true"],"timeout_ms":1000,"image":"evil:latest"}`,
		`{"argv":["true"],"timeout_ms":1000}{"extra":true}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/v1/tasks/1/exec", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer tok")
		w := httptest.NewRecorder()
		rs.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("body %s -> HTTP %d, want 400: %s", body, w.Code, w.Body.String())
		}
	}
}

func TestIsReservedEnvNameAuditAdditions(t *testing.T) {
	for _, name := range []string{
		"GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0",
		"GIT_EXEC_PATH", "OPENSSL_CONF", "CURL_HOME", "ZDOTDIR",
		"PERL5DB", "RUBYLIB", "PIP_CONFIG_FILE",
	} {
		if !isReservedEnvName(name) {
			t.Errorf("expected %q to be reserved", name)
		}
	}
}

func TestStripHopByHopAndConnectMismatch(t *testing.T) {
	pol, err := NewEgressPolicy("t1", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ep := NewEgressProxy(pol)
	req := httptest.NewRequest(http.MethodConnect, "http://evil.example:443", nil)
	req.Host = "allowed.example:443"
	w := httptest.NewRecorder()
	ep.handleConnect(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("mismatched CONNECT -> HTTP %d, want 400", w.Code)
	}

	h := http.Header{
		"Connection":       []string{"X-Custom-Hop, Keep-Alive"},
		"X-Custom-Hop":     []string{"drop-me"},
		"Proxy-Connection": []string{"keep-alive"},
		"X-Keep":           []string{"safe"},
	}
	stripHopByHopHeaders(h)
	if h.Get("X-Custom-Hop") != "" || h.Get("Proxy-Connection") != "" || h.Get("Connection") != "" {
		t.Fatalf("hop-by-hop headers survived: %+v", h)
	}
	if h.Get("X-Keep") != "safe" {
		t.Fatalf("end-to-end header dropped: %+v", h)
	}
}
