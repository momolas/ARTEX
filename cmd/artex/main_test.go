package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/server"
)

// The snapshot must be serializable and must not add fields. Password masking
// itself is config.Redact's contract, covered by config/config_test.go;
// cmd/artex only passes its result through to the log line.
func TestConfigSnapshotSerializesRedactedDSN(t *testing.T) {
	redacted := "postgres://artex:***@localhost:5432/artex?sslmode=disable"
	s := configSnapshot{
		Version:         "test",
		ConfigFileFound: true,
		PGDSN:           redacted,
		PGDSNSource:     "environment variable ARTEX_PG_DSN",
		TrustedProxies:  []string{},
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	if !strings.Contains(out, `"pg_dsn":"`+redacted+`"`) {
		t.Fatalf("snapshot did not serialize the redacted DSN: %s", out)
	}
}

// The shutdown cause must survive the parent context being cancelled first;
// losing it would drop the diagnostic on every graceful stop.
func TestShutdownContextPreservesNamedCause(t *testing.T) {
	signalCtx, signalCancel := context.WithCancel(context.Background())
	ctx, shutdown := shutdownContext(signalCtx)
	defer shutdown(nil)
	signalCancel()
	<-ctx.Done()
	if code, _, _, ok := agent.AbortReason(ctx); !ok || code != "shutdown" {
		t.Fatalf("code=%q ok=%v, want shutdown", code, ok)
	}
}

func TestResolveStartupIsolationNonRootSandboxRequired(t *testing.T) {
	called := false
	priv, iso, err := resolveStartupIsolation(10001, sandbox.ModeRequired, nil, func() (server.ExecPrivilege, server.IsolationStatus, error) {
		called = true
		return server.ExecPrivilege{}, server.IsolationStatus{}, nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if called {
		t.Fatal("non-root panel with ARTEX_SANDBOX=required must not invoke local executor setup")
	}
	if priv.Enabled || iso.Mode != server.IsolationIsolated {
		t.Fatalf("unexpected isolation result: priv=%+v iso=%+v", priv, iso)
	}

	if _, _, err := resolveStartupIsolation(10001, sandbox.ModeRequired, errors.New("chmod failed"), func() (server.ExecPrivilege, server.IsolationStatus, error) {
		t.Fatal("must fail closed before runLocal on keyLockErr")
		return server.ExecPrivilege{}, server.IsolationStatus{}, nil
	}); err == nil {
		t.Fatal("expected fail-closed error on keyLockErr")
	}

	// Root or non-sandboxed runs must use runLocal.
	for _, tc := range []struct {
		euid int
		mode string
	}{{0, sandbox.ModeRequired}, {10001, sandbox.ModeOff}} {
		called = false
		_, _, err := resolveStartupIsolation(tc.euid, tc.mode, nil, func() (server.ExecPrivilege, server.IsolationStatus, error) {
			called = true
			return server.ExecPrivilege{}, server.IsolationStatus{Mode: server.IsolationDegraded}, nil
		})
		if err != nil || !called {
			t.Fatalf("uid=%d mode=%s: called=%v err=%v", tc.euid, tc.mode, called, err)
		}
	}
}
