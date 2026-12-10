package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNewAPIClientValidation(t *testing.T) {
	for _, bad := range []string{
		"",
		"   ",
		"file:///etc/passwd",
		"ftp://example.com",
		"http://user:pass@127.0.0.1:8787",
		"not-a-url",
	} {
		if _, err := newAPIClient(bad, "tok"); err == nil {
			t.Errorf("newAPIClient(%q) succeeded, want error", bad)
		}
	}
	c, err := newAPIClient("http://127.0.0.1:8787/", "secret-token")
	if err != nil {
		t.Fatalf("valid URL rejected: %v", err)
	}
	if c.baseURL != "http://127.0.0.1:8787" {
		t.Fatalf("baseURL = %q, want trimmed", c.baseURL)
	}
}

func TestAPIClientRefusesRedirectsAndRedactsToken(t *testing.T) {
	const secret = "artex-jwt-super-secret-value"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/redirect":
			http.Redirect(w, r, "http://evil.invalid/steal", http.StatusFound)
		case "/api/fail":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("echoed " + secret + " postgres://u:pw@db/artex"))
		}
	}))
	defer ts.Close()

	c, err := newAPIClient(ts.URL, secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.do(context.Background(), http.MethodGet, "/api/redirect", nil); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected redirect refusal, got %v", err)
	}
	_, err = c.do(context.Background(), http.MethodGet, "/api/fail", nil)
	if err == nil {
		t.Fatal("expected HTTP 500 error")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), ":pw@") {
		t.Fatalf("sensitive secret leaked in error: %v", err)
	}
}

func TestMCPStdioServeFullProtocolAndTools(t *testing.T) {
	const token = "bearer-test-token-123"
	var seenAuth []string
	var seenPaths []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = append(seenAuth, r.Header.Get("Authorization"))
		seenPaths = append(seenPaths, r.Method+" "+r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/health":
			_, _ = w.Write([]byte(`{"ok":true,"version":"1.0"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks":
			_, _ = w.Write([]byte(`{"tasks":[{"id":"12","status":"running"}],"active":"12"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/tasks":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("bad create body: %v", err)
			}
			if body["task_mode"] != "coverage" || body["coverage_profile"] != "web_api" {
				t.Errorf("unexpected create payload: %#v", body)
			}
			_, _ = w.Write([]byte(`{"id":"13","status":"queued","task_mode":"coverage"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/12/coverage/frontier":
			_, _ = w.Write([]byte(`{"task_mode":"coverage","open_count":2,"total_count":5}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/exploration/findings":
			_, _ = w.Write([]byte(`{"findings":[{"id":9,"severity":"high"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/exploration/findings/9/retests":
			_, _ = w.Write([]byte(`{"retest":{"id":4,"status":"running"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		}
	}))
	defer ts.Close()

	client, err := newAPIClient(ts.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	srv := newMCPServer(client)

	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"artex_health","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"artex_create_task","arguments":{"description":"target https://app.test","goal":"audit api","task_mode":"coverage","coverage_profile":"web_api"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"artex_get_task_frontier","arguments":{"task_id":"12","limit":25}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"artex_list_findings","arguments":{"task_id":"12"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"artex_start_finding_retest","arguments":{"finding_id":"9","notes":"verify fix"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"artex_get_task","arguments":{"task_id":"../etc/passwd"}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"unknown/method"}`,
		`{not-valid-json`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.serve(context.Background(), strings.NewReader(requests), &out); err != nil {
		t.Fatalf("serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	// 12 input lines minus 1 notification = 11 responses.
	if len(lines) != 11 {
		t.Fatalf("got %d responses, want 11:\n%s", len(lines), out.String())
	}

	// Verify initialize.
	if !strings.Contains(lines[0], `"protocolVersion":"2024-11-05"`) {
		t.Errorf("bad initialize response: %s", lines[0])
	}
	// Verify tools/list exposes read/operator tools and never exposes approval bypass.
	if !strings.Contains(lines[2], `"artex_get_task_frontier"`) || strings.Contains(lines[2], `"decide_approval"`) {
		t.Errorf("unexpected tools/list: %s", lines[2])
	}
	// Verify path traversal task_id was rejected with isError:true and never hit HTTP server.
	if !strings.Contains(lines[8], `"isError":true`) || !strings.Contains(lines[8], "positive integer") {
		t.Errorf("expected invalid task_id error, got %s", lines[8])
	}
	// Verify unknown method (-32601) and parse error (-32700).
	if !strings.Contains(lines[9], `-32601`) {
		t.Errorf("expected -32601, got %s", lines[9])
	}
	if !strings.Contains(lines[10], `-32700`) {
		t.Errorf("expected -32700, got %s", lines[10])
	}

	for _, auth := range seenAuth {
		if auth != "Bearer "+token {
			t.Errorf("unexpected Authorization header: %q", auth)
		}
	}
	wantPaths := []string{
		"GET /api/health",
		"POST /api/tasks",
		"GET /api/tasks/12/coverage/frontier?limit=25",
		"GET /api/exploration/findings?task=12",
		"POST /api/exploration/findings/9/retests",
	}
	if strings.Join(seenPaths, "|") != strings.Join(wantPaths, "|") {
		t.Fatalf("seen paths = %#v, want %#v", seenPaths, wantPaths)
	}
}

func TestNewAPIClientRequiresHTTPSOffLoopbackAndNonEmptyToken(t *testing.T) {
	if _, err := newAPIClient("http://127.0.0.1:8787", "   "); err == nil {
		t.Fatal("empty token should be rejected")
	}
	if _, err := newAPIClient("http://artex.internal:8787", "tok"); err == nil {
		t.Fatal("plain http off-loopback should be rejected by default")
	}
	if _, err := newAPIClient("https://artex.internal:8787", "tok"); err != nil {
		t.Fatalf("https off-loopback should be accepted: %v", err)
	}
	t.Setenv("ARTEX_ALLOW_INSECURE_HTTP", "1")
	if _, err := newAPIClient("http://artex.internal:8787", "tok"); err != nil {
		t.Fatalf("plain http off-loopback should be accepted with opt-in: %v", err)
	}
}

func TestMCPReadOnlyModeFiltersAndBlocksMutatingTools(t *testing.T) {
	var postHits int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			postHits++
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()

	c, err := newAPIClient(ts.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	srv := newMCPServerWithOptions(c, true)
	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"artex_create_task","arguments":{"description":"d","goal":"g"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"artex_health","arguments":{}}}`,
	}, "\n") + "\n"
	var out bytes.Buffer
	if err := srv.serve(context.Background(), strings.NewReader(reqs), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %d responses: %s", len(lines), out.String())
	}
	if strings.Contains(lines[0], "artex_create_task") || strings.Contains(lines[0], "artex_start_finding_retest") {
		t.Fatalf("read-only tools/list leaked mutating tool: %s", lines[0])
	}
	if !strings.Contains(lines[0], "artex_health") {
		t.Fatalf("read-only tools/list missing artex_health: %s", lines[0])
	}
	if !strings.Contains(lines[1], `"isError":true`) || !strings.Contains(lines[1], "read-only mode") {
		t.Fatalf("expected read-only rejection on artex_create_task, got %s", lines[1])
	}
	if postHits != 0 {
		t.Fatalf("mutating POST hit API %d times", postHits)
	}
	if strings.Contains(lines[2], `"isError":true`) {
		t.Fatalf("read tool artex_health failed in read-only mode: %s", lines[2])
	}
}

func TestMCPNotificationsCancelledAbortsInflightRequest(t *testing.T) {
	started := make(chan struct{})
	aborted := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-r.Context().Done():
			close(aborted)
		case <-time.After(3 * time.Second):
		}
	}))
	defer ts.Close()

	c, err := newAPIClient(ts.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	srv := newMCPServer(c)
	pr, pw := io.Pipe()
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- srv.serve(context.Background(), pr, &out)
	}()

	_, _ = io.WriteString(pw, "{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"tools/call\",\"params\":{\"name\":\"artex_health\",\"arguments\":{}}}\n")
	<-started
	_, _ = io.WriteString(pw, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":42}}\n")

	select {
	case <-aborted:
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight HTTP request was not aborted after notifications/cancelled")
	}
	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatalf("serve failed: %v", err)
	}
	if !strings.Contains(out.String(), `"id":42`) || !strings.Contains(out.String(), `"isError":true`) {
		t.Fatalf("expected cancelled tool error response for id 42, got %s", out.String())
	}
}
