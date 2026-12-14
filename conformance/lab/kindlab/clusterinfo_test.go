// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kindlab

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeEngine is the container engine of the kind nodes. Its API server
// answers the anonymous cluster-info probe with 200 until it is restarted
// (crictl stop, or a new static pod manifest), then with 401; a file
// $STATE.code fixes the answer, and while $STATE.down exists and no manifest
// was written it does not answer at all. A restart keeps a copy of the
// authentication configuration it started with in $STATE.restarted and
// starts container apiserver-<n+1>. The static pod manifest is kubeadm's
// ($MANIFEST) until one is written to $STATE.manifest. crictl exec runs the
// probe in the container: ok, or the content of $STATE.probe.
const fakeEngine = `#!/bin/sh
printf '%s\n' "$*" >> "$LOG"
[ "$1" = exec ] || exit 0
shift
[ "$1" = -i ] && shift
shift
gen=$(cat "$STATE.gen" 2>/dev/null || echo 1)
restart() { cp "$AUTH" "$STATE.restarted"; echo $((gen + 1)) > "$STATE.gen"; }
case "$1 $2" in
  "cat /etc/kubernetes/manifests/kube-apiserver.yaml")
    if [ -f "$STATE.manifest" ]; then cat "$STATE.manifest"; else cat "$MANIFEST"; fi ;;
  "sh -c") cat > "$STATE.manifest"; restart ;;
  "crictl ps") echo "apiserver-$gen" ;;
  "crictl stop") restart ;;
  "crictl exec") if [ -f "$STATE.probe" ]; then cat "$STATE.probe"; exit 1; else printf ok; fi ;;
  "kubectl --kubeconfig") cat > "$STATE.applied" ;;
  curl*)
    if [ -f "$STATE.code" ]; then cat "$STATE.code"
    elif [ -f "$STATE.down" ] && [ ! -f "$STATE.manifest" ]; then exit 7
    elif [ -f "$STATE.restarted" ]; then printf 401
    else printf 200; fi ;;
esac
`

type authEnv struct {
	*env
	auth, engineLog, engineState, atCreate string
}

func newAuthEnv(t *testing.T) *authEnv {
	t.Helper()
	e := &authEnv{env: newEnv(t, "kind-node")}
	bin := filepath.Dir(e.kindLog)
	e.auth = filepath.Join(e.dir, "state", "apiserver", "authentication-config.yaml")
	e.engineLog, e.engineState = filepath.Join(bin, "engine.log"), filepath.Join(bin, "engine.state")
	e.atCreate = filepath.Join(bin, "auth-at-create.yaml")
	kind := strings.Replace(fakeKind, `case "$cmd" in`,
		`[ "$cmd" = "create cluster" ] && cp '`+e.auth+`' '`+e.atCreate+`'`+"\ncase \"$cmd\" in", 1)
	e.runner.Kind = tool(t, bin, "kind-auth", kind, e.kindLog, e.kindState)
	return e
}

func (e *authEnv) stage1() string {
	e.t.Helper()
	files, err := APIServerFiles(repoRoot, e.lab)
	if err != nil {
		e.t.Fatal(err)
	}
	return string(files["authentication-config.yaml"])
}

func (e *authEnv) read(p string) string {
	e.t.Helper()
	data, err := os.ReadFile(p) //nolint:gosec // a file of the test
	if err != nil {
		e.t.Fatal(err)
	}
	return string(data)
}

// kubeadm join finds the control plane through the anonymous cluster-info
// ConfigMap, which the stage-1 authentication configuration does not let
// through. The cluster is created with that one path added; then the
// stage-1 file is back, and the API server, which reads its anonymous
// settings only at start, is restarted until the anonymous cluster-info
// request is refused (401) as on servers.
func TestCreateAllowsClusterInfoOnlyWhileTheNodesJoin(t *testing.T) {
	e := newAuthEnv(t)
	if err := e.runner.Create(context.Background()); err != nil {
		t.Fatal(err)
	}
	stage1 := e.stage1()
	atCreate := e.read(e.atCreate)
	if !strings.Contains(atCreate, "- path: "+clusterInfoPath) {
		t.Errorf("authentication configuration at kind create has no anonymous %s:\n%s", clusterInfoPath, atCreate)
	}
	if got := strings.Replace(atCreate, "\n    - path: "+clusterInfoPath, "", 1); got != stage1 {
		t.Errorf("authentication configuration at kind create differs from stage 1 by more than the cluster-info path:\n%s", atCreate)
	}
	if got := e.read(e.auth); got != stage1 {
		t.Errorf("authentication configuration after create is not the stage-1 file:\n%s", got)
	}
	if got := e.read(e.engineState + ".restarted"); got != stage1 {
		t.Errorf("the API server restarted with:\n%s\nwant the stage-1 file", got)
	}
	// The new static pod manifest with the authenticated probes
	// (probes_test.go) restarts the API server with the stage-1 file, so no
	// further restart is needed.
	log := strings.Join(readLines(t, e.engineLog), "\n")
	for _, want := range []string{
		"exec officina-lab0-control-plane crictl ps --name kube-apiserver -q",
		"exec -i officina-lab0-control-plane sh -c ",
		"https://127.0.0.1:6443" + clusterInfoPath,
	} {
		if !strings.Contains(log, want) {
			t.Errorf("engine calls lack %q:\n%s", want, log)
		}
	}
}

// A create on a cluster whose API server already refuses the anonymous
// cluster-info request restarts nothing.
func TestCreateOnARestoredClusterRestartsNothing(t *testing.T) {
	e := newAuthEnv(t)
	if err := e.runner.Create(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.engineLog, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.runner.Create(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := e.read(e.auth); got != e.stage1() {
		t.Errorf("authentication configuration after the second create is not the stage-1 file:\n%s", got)
	}
	if n := count(readLines(t, e.engineLog), "exec officina-lab0-control-plane crictl"); n != 0 {
		t.Errorf("%d crictl calls on a restored cluster, want none", n)
	}
}

// When the API server still lets the anonymous cluster-info request
// through after the restart, create fails and says so.
func TestCreateFailsWhileClusterInfoStaysAnonymous(t *testing.T) {
	e := newAuthEnv(t)
	if err := os.WriteFile(e.engineState+".code", []byte("200"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := e.runner.Create(context.Background())
	if err == nil || !strings.Contains(err.Error(), "cluster-info") {
		t.Fatalf("create: %v, want an error naming cluster-info", err)
	}
}
