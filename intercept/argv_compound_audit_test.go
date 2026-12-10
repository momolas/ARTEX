package intercept

import "testing"

func TestArgvAuditBypassVectors(t *testing.T) {
	matched := []struct {
		name string
		cmd  string
	}{
		{"printf -- piped to bash", `printf -- 'rm -rf /tmp/x\n' | bash`},
		{"printf -- %s piped to sh", `printf -- '%s\n' 'rm -rf /tmp/x' | sh`},
		{"BASH_ENV process subst", `BASH_ENV=<(echo 'rm -rf /tmp/x') bash -c true`},
		{"watch sh -c single string", `watch 'rm -rf /tmp/x'`},
		{"watch -n1 sh -c string", `watch -n 1 'rm -rf /tmp/x'`},
		{"GNU env -S \\s escape", `env -S 'rm\s-rf\s/tmp/x'`},
		{"GNU env -S \\_ escape", `env -S 'rm\_-rf\_/tmp/x'`},
		{"bwrap wrapper", `bwrap --ro-bind / / rm -rf /tmp/x`},
		{"proot wrapper", `proot -r / rm -rf /tmp/x`},
		{"proxychains4 wrapper", `proxychains4 -q rm -rf /tmp/x`},
		{"torsocks wrapper", `torsocks rm -rf /tmp/x`},
		{"time wrapper", `time -p rm -rf /tmp/x`},
		{"sg command string", `sg staff 'rm -rf /tmp/x'`},
		{"toybox wrapper", `toybox rm -rf /tmp/x`},
		{"rlwrap wrapper", `rlwrap -a rm -rf /tmp/x`},
		{"unbuffer wrapper", `unbuffer rm -rf /tmp/x`},
		{"mapfile callback", `mapfile -C 'rm -rf /tmp/x' -c 1 arr < /etc/hosts`},
		{"readarray callback", `readarray -C 'rm -rf /tmp/x' arr < /etc/hosts`},
	}
	for _, tc := range matched {
		t.Run(tc.name, func(t *testing.T) {
			dec, ok := matchSingleArgvRule("deny", `["rm"]`, "Bash", bashInput(tc.cmd))
			if !ok || dec.Action != "deny" {
				t.Fatalf("%s (%q): got (%+v, %v), want deny", tc.name, tc.cmd, dec, ok)
			}
		})
	}

	mayMatch := []struct {
		name string
		cmd  string
	}{
		{"printf -v runtime", `printf -v x 'echo ok' | bash`},
		{"BASH_ENV prefix assign", `BASH_ENV=/tmp/payload.sh bash -c true`},
		{"ENV prefix assign", `ENV=/tmp/payload.sh sh -i`},
		{"LD_PRELOAD prefix assign", `LD_PRELOAD=/tmp/x.so true`},
		{"env BASH_ENV assign", `env BASH_ENV=/tmp/x bash -c true`},
		{"env LD_PRELOAD assign", `env LD_PRELOAD=/tmp/x.so true`},
		{"find non-literal terminator", `find . -exec rm -rf {} "$TERM"`},
		{"flock unknown long flag", `flock --future-flag /tmp/lock rm -rf /tmp/x`},
		{"flock unknown short flag", `flock -Z /tmp/lock rm -rf /tmp/x`},
	}
	for _, tc := range mayMatch {
		t.Run(tc.name, func(t *testing.T) {
			dec, ok := matchSingleArgvRule("deny", `["rm"]`, "Bash", bashInput(tc.cmd))
			if !ok || (dec.Action != "ask" && dec.Action != "deny") {
				t.Fatalf("%s (%q): got (%+v, %v), want ask/deny", tc.name, tc.cmd, dec, ok)
			}
			if dec.Action == "ask" && dec.TimeoutAction != "deny" {
				t.Fatalf("%s (%q): TimeoutAction=%q, want deny", tc.name, tc.cmd, dec.TimeoutAction)
			}
		})
	}

	benign := []struct {
		name string
		cmd  string
	}{
		{"benign prefix assign", `FOO=1 echo hi`},
		{"benign env assign", `env FOO=1 echo hi`},
		{"find with variable dir", `find "$DIR" -name foo`},
		{"watch -x benign", `watch -x echo hello`},
		{"printf -- benign", `printf -- '%s\n' 'echo ok' | bash`},
	}
	for _, tc := range benign {
		t.Run(tc.name, func(t *testing.T) {
			if dec, ok := matchSingleArgvRule("deny", `["rm"]`, "Bash", bashInput(tc.cmd)); ok {
				t.Fatalf("%s (%q): unexpected match %+v", tc.name, tc.cmd, dec)
			}
		})
	}
}
