// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kindlab

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// unsealEngine is the container engine of the kind nodes for the unseal-key
// step. Each node runs commands as root; the key exists while $STATE.key
// exists, and chown and chmod on it are recorded in $STATE.owner and
// $STATE.mode, which stat prints (the deployer's 65532:65532 0400 before).
const unsealEngine = `#!/bin/sh
printf '%s\n' "$*" >> "$LOG"
[ "$1" = exec ] || exit 0
shift
node=$1
shift
case "$1" in
  test) [ -f "$STATE.key" ] ;;
  chown) [ -f "$STATE.key" ] || exit 1; echo "$2" > "$STATE.owner" ;;
  chmod) [ -f "$STATE.key" ] || exit 1; echo "$2" > "$STATE.mode" ;;
  stat)
    [ -f "$STATE.key" ] || exit 1
    owner=$(cat "$STATE.owner" 2>/dev/null || echo 65532:65532)
    mode=$(cat "$STATE.mode" 2>/dev/null || echo 0400)
    printf '%s %s\n' "$owner" "${mode#0}" ;;
  *) exit 2 ;;
esac
`

func newUnsealEnv(t *testing.T) (*env, string, string) {
	t.Helper()
	e := newEnv(t, "kind-node")
	bin := t.TempDir()
	log, state := filepath.Join(bin, "engine.log"), filepath.Join(bin, "engine.state")
	e.runner.Engine = tool(t, bin, "engine", unsealEngine, log, state)
	return e, log, state
}

// On servers stage 1 places the unseal key owned by OpenBao's user and
// readable by it only; on a kind lab the deployer writes it as its own user
// into the directory the nodes share. The unseal-key step gives the key the
// stage-1 owner and mode, as root inside the nodes, and checks it on every
// node.
func TestUnsealKeyGetsTheStage1OwnerAndMode(t *testing.T) {
	e, log, state := newUnsealEnv(t)
	if err := os.WriteFile(state+".key", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.runner.UnsealKey(context.Background()); err != nil {
		t.Fatalf("unseal-key: %v", err)
	}
	key := "/var/lib/officina/openbao-unseal/unseal.key"
	calls := strings.Join(readLines(t, log), "\n")
	for _, want := range []string{
		"exec officina-lab0-control-plane chown 100:100 " + key,
		"exec officina-lab0-control-plane chmod 0400 " + key,
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("engine calls lack %q:\n%s", want, calls)
		}
	}
	for _, n := range e.lab.Nodes() {
		if !strings.Contains(calls, "exec "+n+" stat -c %u:%g %a "+key) {
			t.Errorf("the key is not checked on %s:\n%s", n, calls)
		}
	}
	if !strings.Contains(e.out.String(), "100:100 400") {
		t.Errorf("output does not show the key's owner and mode: %q", e.out.String())
	}
	// Run again: nothing left to change, still passes.
	if err := e.runner.UnsealKey(context.Background()); err != nil {
		t.Errorf("second run: %v", err)
	}
}

// Before stage 1 of apply has written the key there is nothing to change:
// the step says so and changes nothing.
func TestUnsealKeyBeforeTheKeyExists(t *testing.T) {
	e, log, _ := newUnsealEnv(t)
	if err := e.runner.UnsealKey(context.Background()); err != nil {
		t.Fatalf("unseal-key: %v", err)
	}
	calls := strings.Join(readLines(t, log), "\n")
	if strings.Contains(calls, "chown") || strings.Contains(calls, "chmod") {
		t.Errorf("changed a key that does not exist:\n%s", calls)
	}
	if !strings.Contains(e.out.String(), "no unseal key") {
		t.Errorf("output %q does not say that there is no key yet", e.out.String())
	}
}

// A node that shows another owner or mode after the change fails the step.
func TestUnsealKeyFailsWhenANodeDisagrees(t *testing.T) {
	e, _, state := newUnsealEnv(t)
	if err := os.WriteFile(state+".key", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// chmod goes wrong: the mode becomes 0644.
	script, err := os.ReadFile(e.runner.Engine)
	if err != nil {
		t.Fatal(err)
	}
	broken := strings.Replace(string(script), `chmod) [ -f "$STATE.key" ] || exit 1; echo "$2" > "$STATE.mode" ;;`,
		`chmod) echo 0644 > "$STATE.mode" ;;`, 1)
	if err := os.WriteFile(e.runner.Engine, []byte(broken), 0o755); err != nil { //nolint:gosec // the test's fake engine
		t.Fatal(err)
	}
	err = e.runner.UnsealKey(context.Background())
	if err == nil || !strings.Contains(err.Error(), "100:100 644") {
		t.Errorf("a node with mode 0644 passed: %v", err)
	}
}

// The owner and mode are the ones of the stage-1 role on servers.
func TestUnsealKeyOwnerIsTheStage1Role(t *testing.T) {
	defaults, err := os.ReadFile(filepath.Join(repoRoot, "bootloader", "ansible", "roles", "openbao_unseal_key", "defaults", "main.yml"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^openbao_unseal_key_uid: (\d+)$`).FindSubmatch(defaults)
	if m == nil || string(m[1]) != OpenBaoUID {
		t.Errorf("role uid %q, kind tooling %s", m, OpenBaoUID)
	}
	tasks, err := os.ReadFile(filepath.Join(repoRoot, "bootloader", "ansible", "roles", "openbao_unseal_key", "tasks", "main.yml"))
	if err != nil {
		t.Fatal(err)
	}
	place := regexp.MustCompile(`(?s)- name: Place the unseal key where it is missing.*?mode: "(\d+)"`).FindSubmatch(tasks)
	if place == nil || string(place[1]) != UnsealKeyMode {
		t.Errorf("role key mode %q, kind tooling %s", place, UnsealKeyMode)
	}
}
