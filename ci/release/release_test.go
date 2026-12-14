// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package release tests the maintainer release and pinning scripts against an
// in-process OCI registry, a fake image builder and a fake signer.
package release

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"sigs.k8s.io/yaml"
)

const (
	lockRel    = "charts/officina-sdv/components.lock.yaml"
	releaseKey = "openbao://officina-release-signing"
	binarySHA  = "5e5f2b1c9a0d4e3f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f"

	mainSnapshot     = "https://snapshot.debian.org/archive/debian/20261027T000000Z/"
	securitySnapshot = "https://snapshot.debian.org/archive/debian-security/20261027T000000Z/"
)

var scripts = []string{"release-images.sh", "pin-images.sh", "release-deployer.sh", "pin-deployer.sh"}

// tools holds binaries built once for every test.
var tools struct {
	dir, lockResolve, buildx string
}

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "release-test-tools-")
	if err != nil {
		panic(err)
	}
	tools.dir = dir
	tools.lockResolve = filepath.Join(dir, "lock-resolve")
	tools.buildx = filepath.Join(dir, "fakebuildx")
	for out, pkg := range map[string]string{
		tools.lockResolve: "github.com/officina-sdv/officina-sdv/conformance/lockcheck/cmd/lock-resolve",
		tools.buildx:      "./testdata/fakebuildx",
	} {
		cmd := exec.Command("go", "build", "-o", out, pkg)
		if msg, err := cmd.CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "build %s: %v\n%s", pkg, err, msg)
			_ = os.RemoveAll(dir)
			os.Exit(1)
		}
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

const cosignStub = `#!/usr/bin/env bash
# Fake signer: records every call; signs and attests into a state directory.
set -euo pipefail
echo "$*" >>"$COSIGN_STUB_STATE/log"
cmd="$1"; shift
ref="${@: -1}"
digest="${ref##*@}"
hex="${digest#sha256:}"
type=""; pred=""; key=""
while [ $# -gt 0 ]; do
  case "$1" in
    --type) type="$2"; shift 2 ;;
    --predicate) pred="$2"; shift 2 ;;
    --key) key="$2"; shift 2 ;;
    --signing-config) cp "$2" "$COSIGN_STUB_STATE/signing-config.json"; shift 2 ;;
    *) shift ;;
  esac
done
case "$cmd" in
  public-key) cat "$COSIGN_STUB_PUBKEY" ;;
  sign) touch "$COSIGN_STUB_STATE/signed-$hex" ;;
  attest) cp "$pred" "$COSIGN_STUB_STATE/att-$hex-$type" ;;
  verify)
    [ -f "$COSIGN_STUB_STATE/signed-$hex" ] || { echo "Error: no matching signatures" >&2; exit 1; }
    echo '[{"critical":{"image":{"docker-manifest-digest":"'"$digest"'"}}}]' ;;
  verify-attestation)
    f="$COSIGN_STUB_STATE/att-$hex-$type"
    [ -f "$f" ] || { echo "Error: no matching attestations" >&2; exit 1; }
    stmt='{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://spdx.dev/Document","subject":[{"name":"'"${ref%@*}"'","digest":{"sha256":"'"$hex"'"}}],"predicate":'"$(cat "$f")"'}'
    printf '{"payloadType":"application/vnd.in-toto+json","payload":"%s","signatures":[]}\n' "$(printf '%s' "$stmt" | base64 -w0)" ;;
  *) echo "unexpected cosign command $cmd" >&2; exit 1 ;;
esac
`

// trivyStub is the locked SBOM generator: it reports its version and writes an
// SPDX JSON SBOM that describes the image by its digest.
const trivyStub = `#!/usr/bin/env bash
set -euo pipefail
echo "$*" >>"$COSIGN_STUB_STATE/trivy.log"
if [ "${1:-}" = "--version" ] || [ "${1:-}" = "version" ]; then
  printf 'Version: %s\n' "${TRIVY_STUB_VERSION:-0.75.0}"; exit 0
fi
[ "$1" = "image" ] || { echo "unexpected trivy command $1" >&2; exit 1; }
shift
fmt=""; out=""; ref=""
while [ $# -gt 0 ]; do
  case "$1" in
    --format) fmt="$2"; shift 2 ;;
    --output) out="$2"; shift 2 ;;
    --*) shift ;;
    *) ref="$1"; shift ;;
  esac
done
[ "$fmt" = "spdx-json" ] && [ -n "$out" ] || { echo "trivy stub needs --format spdx-json --output" >&2; exit 1; }
digest="${ref##*@}"; repo="${ref%@*}"; name="${repo##*/}"
printf '{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"%s","documentDescribes":["SPDXRef-image"],"packages":[{"SPDXID":"SPDXRef-image","name":"%s","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:oci/%s@%s"}]}]}\n' "$name" "$name" "$name" "${digest/:/%3A}" >"$out"
`

const identityStub = `#!/usr/bin/env bash
printf '%s\n' "$IDENTITY_JSON"
exit "${IDENTITY_EXIT:-0}"
`

type env struct {
	t       *testing.T
	repo    string
	regHost string
	state   string
	vars    map[string]string
	n       string // commit N
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func (e *env) git(args ...string) string {
	e.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = e.repo
	cmd.Env = e.environ()
	out, err := cmd.CombinedOutput()
	if err != nil {
		e.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (e *env) write(rel, content string) {
	e.t.Helper()
	p := filepath.Join(e.repo, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) environ() []string {
	out := []string{
		"HOME=" + e.t.TempDir(),
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_AUTHOR_NAME=Release Maintainer", "GIT_AUTHOR_EMAIL=maintainer@example.org",
		"GIT_COMMITTER_NAME=Release Maintainer", "GIT_COMMITTER_EMAIL=maintainer@example.org",
	}
	for k, v := range e.vars {
		out = append(out, k+"="+v)
	}
	return out
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, repo: t.TempDir(), state: t.TempDir(), vars: map[string]string{}}
	reg := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(reg.Close)
	e.regHost = strings.TrimPrefix(reg.URL, "http://")

	bin := t.TempDir()
	for file, content := range map[string]string{"cosign": cosignStub, "trivy": trivyStub, "identity": identityStub} {
		if err := os.WriteFile(filepath.Join(bin, file), []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	e.vars = map[string]string{
		"PATH":                     bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"COSIGN_STUB_STATE":        e.state,
		"FAKEBUILDX_LOG":           filepath.Join(e.state, "buildx.log"),
		"FAKEBUILDX_INSECURE":      "1",
		"FAKEBUILDX_BINARY_SHA256": binarySHA,
		"OFFICINA_REGISTRY":        e.regHost + "/officina-sdv",
		"OFFICINA_BUILDX":          tools.buildx,
		"OFFICINA_IDENTITY_CMD":    filepath.Join(bin, "identity"),
		"OFFICINA_RELEASE_DIR":     filepath.Join(e.state, "release"),
		"OFFICINA_VERSION":         "0.1.0",
		"LOCK_RESOLVE":             tools.lockResolve,
		"IDENTITY_JSON":            `{"username":"maintainer","verified":true,"roles":["officina-admin"]}`,
	}
	if err := os.WriteFile(filepath.Join(e.state, "log"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// A throwaway release key: the signer's public key, committed at the
	// repository root.
	pub := throwawayPublicKey(t)
	e.vars["COSIGN_STUB_PUBKEY"] = filepath.Join(e.state, "release-key.pub")
	if err := os.WriteFile(e.vars["COSIGN_STUB_PUBKEY"], []byte(pub), 0o600); err != nil {
		t.Fatal(err)
	}
	e.write("officina-release.pub", pub)

	// Base images, locked by digest with their SBOMs.
	baseSBOM := `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"base","packages":[]}` + "\n"
	e.write("charts/officina-sdv/sbom/distroless-static.spdx.json", baseSBOM)
	e.write("charts/officina-sdv/sbom/debian-13-slim.spdx.json", baseSBOM)
	e.write(lockRel, fmt.Sprintf(`# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
apiVersion: platform.officina-sdv.github.io/v1alpha1
kind: ComponentLock
components:
  - name: distroless-static
    kind: image
    version: nonroot
    source: gcr.io/distroless/static
    digest: sha256:%[1]s
    licence: Apache-2.0
    stage: deployer
    sbom:
      path: charts/officina-sdv/sbom/distroless-static.spdx.json
      sha256: "%[2]s"
  - name: debian-13-slim
    kind: image
    version: trixie-slim
    source: docker.io/library/debian
    digest: sha256:%[3]s
    licence: Apache-2.0
    stage: deployer
    sbom:
      path: charts/officina-sdv/sbom/debian-13-slim.spdx.json
      sha256: "%[2]s"
  - name: trivy
    kind: binary
    version: 0.75.0
    source: https://example.invalid/trivy_0.75.0_Linux-64bit.tar.gz
    digest: sha256:%[4]s
    licence: Apache-2.0
    stage: deployer
`, strings.Repeat("1a", 32), sha([]byte(baseSBOM)), strings.Repeat("2b", 32), strings.Repeat("3c", 32)))
	for _, cf := range []string{"cmd/officina-handshake/Containerfile", "cmd/officina-sweeper/Containerfile"} {
		e.write(cf, "# SPDX-License-Identifier: Apache-2.0\nFROM scratch\n")
	}
	e.write("bootloader/Containerfile", "# SPDX-License-Identifier: Apache-2.0\n"+
		"ARG DISTRIBUTION_SNAPSHOT="+mainSnapshot+"\n"+
		"ARG DISTRIBUTION_SECURITY_SNAPSHOT="+securitySnapshot+"\n"+
		"FROM scratch AS build\nFROM scratch AS binary-hash\nFROM scratch\n")
	e.write("bootloader/distribution-packages.txt", "# SPDX-License-Identifier: Apache-2.0\npython3 3.13.5-1\n")
	e.git("init", "-q", "-b", "development")
	e.git("add", "-A")
	e.git("commit", "-q", "-s", "-m", "Code")
	e.n = e.git("rev-parse", "HEAD")
	return e
}

func (e *env) run(script string, extra ...string) (int, string) {
	e.t.Helper()
	cmd := exec.Command("bash", filepath.Join(scriptDir(e.t), script))
	cmd.Dir = e.repo
	cmd.Env = append(e.environ(), extra...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		var ee *exec.ExitError
		if ok := asExit(err, &ee); ok {
			return ee.ExitCode(), string(out)
		}
		e.t.Fatalf("%s: %v", script, err)
	}
	return 0, string(out)
}

func asExit(err error, target **exec.ExitError) bool {
	ee, ok := err.(*exec.ExitError) //nolint:errorlint // exec returns the concrete type
	if ok {
		*target = ee
	}
	return ok
}

func scriptDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func (e *env) cosignLog() string {
	e.t.Helper()
	b, err := os.ReadFile(filepath.Join(e.state, "log"))
	if err != nil {
		e.t.Fatal(err)
	}
	return string(b)
}

func (e *env) releaseFile(name string) map[string]string {
	e.t.Helper()
	b, err := os.ReadFile(filepath.Join(e.vars["OFFICINA_RELEASE_DIR"], name))
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			out[k] = v
		}
	}
	return out
}

type lockEntry map[string]any

func (e *env) entry(name string) lockEntry {
	e.t.Helper()
	b, err := os.ReadFile(filepath.Join(e.repo, lockRel))
	if err != nil {
		e.t.Fatal(err)
	}
	var doc struct {
		Components []lockEntry `json:"components"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		e.t.Fatal(err)
	}
	for _, c := range doc.Components {
		if c["name"] == name {
			return c
		}
	}
	return nil
}

func (e *env) labels(ref string) map[string]string {
	e.t.Helper()
	r, err := name.ParseReference(ref, name.Insecure)
	if err != nil {
		e.t.Fatal(err)
	}
	img, err := remote.Image(r)
	if err != nil {
		e.t.Fatalf("image %s not in the registry: %v", ref, err)
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		e.t.Fatal(err)
	}
	return cfg.Config.Labels
}

func TestScriptsRefuseInCI(t *testing.T) {
	e := newEnv(t)
	for _, s := range scripts {
		code, out := e.run(s, "CI=true")
		if code == 0 || !strings.Contains(out, "CI=true") {
			t.Errorf("%s ran with CI=true (exit %d)\n%s", s, code, out)
		}
	}
	if log := e.cosignLog(); log != "" {
		t.Errorf("signer called with CI=true:\n%s", log)
	}
}

func TestScriptsRequireVerifiedMaintainer(t *testing.T) {
	cases := map[string][]string{
		"identity command fails": {"IDENTITY_EXIT=9"},
		"auditor only":           {`IDENTITY_JSON={"username":"auditor","verified":true,"roles":["officina-auditor"]}`},
		"unverified":             {`IDENTITY_JSON={"username":"maintainer","verified":false,"roles":["officina-admin"]}`},
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			for _, s := range scripts {
				if code, out := e.run(s, extra...); code == 0 || !strings.Contains(out, "maintainer identity") {
					t.Errorf("%s ran without a verified maintainer identity (exit %d)\n%s", s, code, out)
				}
			}
			if log := e.cosignLog(); log != "" {
				t.Errorf("signer called:\n%s", log)
			}
		})
	}
}

func TestReleaseKeyIsAReferenceNeverAFile(t *testing.T) {
	e := newEnv(t)
	keyFile := filepath.Join(t.TempDir(), "release.key")
	e.write("unused", "")
	for _, key := range []string{keyFile, "file://" + keyFile, "release.key"} {
		if code, out := e.run("release-images.sh", "OFFICINA_RELEASE_KEY="+key); code == 0 || !strings.Contains(out, "key reference") {
			t.Errorf("release-images accepted key %q (exit %d)\n%s", key, code, out)
		}
	}
	if log := e.cosignLog(); log != "" {
		t.Errorf("signer called with a key file:\n%s", log)
	}
}

func TestReleaseAndPinFlow(t *testing.T) {
	e := newEnv(t)
	reg := e.vars["OFFICINA_REGISTRY"]

	// The deployer is built only from the pinning commit.
	if code, out := e.run("release-deployer.sh"); code == 0 || !strings.Contains(out, "pinning commit") {
		t.Fatalf("release-deployer ran on an unpinned commit (exit %d)\n%s", code, out)
	}

	// Commit N: release both project images.
	if code, out := e.run("release-images.sh"); code != 0 {
		t.Fatalf("release-images: exit %d\n%s", code, out)
	}
	imgs := e.releaseFile("images.env")
	if imgs["built-from"] != e.n {
		t.Errorf("images built from %q, want %s", imgs["built-from"], e.n)
	}
	log := e.cosignLog()
	for _, img := range []string{"officina-handshake", "officina-sweeper"} {
		d := imgs[img]
		ref := reg + "/" + img + "@" + d
		if e.labels(ref)["org.opencontainers.image.revision"] != e.n {
			t.Errorf("%s: revision label is not commit N", img)
		}
		for _, want := range []string{
			"sign --yes --key " + releaseKey,
			"attest --yes --key " + releaseKey,
			"--type spdxjson",
			"--type slsaprovenance1",
		} {
			found := false
			for _, line := range strings.Split(log, "\n") {
				if strings.Contains(line, want) && strings.HasSuffix(line, ref) {
					found = true
				}
			}
			if !found {
				t.Errorf("%s: no signer call %q for %s\n%s", img, want, ref, log)
			}
		}
	}
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, ".key") || strings.Contains(line, ".pem") {
			t.Errorf("signer used a key file: %s", line)
		}
	}

	// Commit N+1: pin the project images.
	if code, out := e.run("pin-images.sh"); code != 0 {
		t.Fatalf("pin-images: exit %d\n%s", code, out)
	}
	pinning := e.git("rev-parse", "HEAD")
	if e.git("rev-parse", "HEAD~1") != e.n {
		t.Fatalf("pin-images did not create the pinning commit on top of N")
	}
	if msg := e.git("log", "-1", "--format=%B"); !strings.Contains(msg, "Signed-off-by: Release Maintainer <maintainer@example.org>") {
		t.Errorf("pinning commit not signed off:\n%s", msg)
	}
	for _, img := range []string{"officina-handshake", "officina-sweeper"} {
		ent := e.entry(img)
		if ent == nil {
			t.Fatalf("%s not in the lock", img)
		}
		if ent["digest"] != imgs[img] || ent["builtFrom"] != e.n || ent["baseImage"] != "distroless-static" {
			t.Errorf("%s: lock entry %v", img, ent)
		}
		sb, _ := ent["sbom"].(map[string]any)
		data, err := os.ReadFile(filepath.Join(e.repo, fmt.Sprint(sb["path"])))
		if err != nil {
			t.Fatalf("%s: SBOM not committed: %v", img, err)
		}
		if sb["sha256"] != sha(data) || !strings.Contains(string(data), strings.Replace(imgs[img], ":", "%3A", 1)) {
			t.Errorf("%s: recorded SBOM is not the attached one", img)
		}
	}
	if st := e.git("status", "--porcelain"); st != "" {
		t.Errorf("pin-images left uncommitted changes:\n%s", st)
	}

	// Built from N+1: the deployer.
	if code, out := e.run("release-deployer.sh"); code != 0 {
		t.Fatalf("release-deployer: exit %d\n%s", code, out)
	}
	dep := e.releaseFile("deployer.env")
	if dep["built-from"] != pinning {
		t.Errorf("deployer built from %q, want the pinning commit %s", dep["built-from"], pinning)
	}
	ref := reg + "/officina-bootloader@" + dep["officina-bootloader"]
	labels := e.labels(ref)
	if labels["org.opencontainers.image.revision"] != pinning {
		t.Errorf("deployer revision label %q, want %s", labels["org.opencontainers.image.revision"], pinning)
	}
	if labels["io.github.officina-sdv.bootloader.binary-sha256"] != binarySHA {
		t.Errorf("deployer binary hash label %q", labels["io.github.officina-sdv.bootloader.binary-sha256"])
	}
	buildLog, _ := os.ReadFile(filepath.Join(e.state, "buildx.log"))
	if !strings.Contains(string(buildLog), "--build-arg VCS_REVISION="+pinning) || !strings.Contains(string(buildLog), "--build-arg BINARY_SHA256="+binarySHA) {
		t.Errorf("deployer not built with the revision and binary hash build arguments:\n%s", buildLog)
	}
	signed := false
	for _, line := range strings.Split(e.cosignLog(), "\n") {
		if strings.HasPrefix(line, "sign --yes --key "+releaseKey+" ") && strings.Contains(line, "--signing-config ") &&
			strings.Contains(line, "--recursive") && strings.HasSuffix(line, " "+ref) {
			signed = true
		}
	}
	if !signed {
		t.Errorf("deployer not signed with the release key reference and the offline signing configuration\n%s", e.cosignLog())
	}

	// Commit N+2: pin the deployer.
	if code, out := e.run("pin-deployer.sh"); code != 0 {
		t.Fatalf("pin-deployer: exit %d\n%s", code, out)
	}
	if e.git("rev-parse", "HEAD~1") != pinning {
		t.Fatalf("pin-deployer did not commit on top of the pinning commit")
	}
	ent := e.entry("officina-bootloader")
	if ent == nil || ent["kind"] != "image" || ent["digest"] != dep["officina-bootloader"] || ent["builtFrom"] != pinning || ent["baseImage"] != "debian-13-slim" {
		t.Errorf("deployer lock entry: %v", ent)
	}
	notes, err := os.ReadFile(filepath.Join(e.repo, "docs/release-notes/v0.1.0.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(notes), ref) {
		t.Errorf("release notes do not name the deployer digest:\n%s", notes)
	}
	if st := e.git("status", "--porcelain"); st != "" {
		t.Errorf("pin-deployer left uncommitted changes:\n%s", st)
	}
}

func TestPinImagesRefusesCommitNotAncestorOfHead(t *testing.T) {
	e := newEnv(t)
	if code, out := e.run("release-images.sh"); code != 0 {
		t.Fatalf("release-images: exit %d\n%s", code, out)
	}
	e.git("checkout", "-q", "-b", "side")
	e.write("side.txt", "side\n")
	e.git("add", "side.txt")
	e.git("commit", "-q", "-s", "-m", "Side")
	side := e.git("rev-parse", "HEAD")
	e.git("checkout", "-q", "development")
	envFile := filepath.Join(e.vars["OFFICINA_RELEASE_DIR"], "images.env")
	b, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envFile, []byte(strings.Replace(string(b), "built-from="+e.n, "built-from="+side, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	head := e.git("rev-parse", "HEAD")
	if code, out := e.run("pin-images.sh"); code == 0 || !strings.Contains(out, "not an ancestor") {
		t.Fatalf("pin-images accepted a commit that is not an ancestor of HEAD (exit %d)\n%s", code, out)
	}
	if e.git("rev-parse", "HEAD") != head || e.entry("officina-handshake") != nil {
		t.Errorf("refused pin changed the repository")
	}
}

func TestPinDeployerRefusesUnsignedDigest(t *testing.T) {
	e := newEnv(t)
	img, _ := random.Image(64, 1)
	r, _ := name.ParseReference(e.vars["OFFICINA_REGISTRY"]+"/officina-bootloader:unsigned", name.Insecure)
	if err := remote.Write(r, img); err != nil {
		t.Fatal(err)
	}
	d, _ := img.Digest()
	if err := os.MkdirAll(e.vars["OFFICINA_RELEASE_DIR"], 0o700); err != nil {
		t.Fatal(err)
	}
	content := "built-from=" + e.n + "\nofficina-bootloader=" + d.String() + "\n"
	if err := os.WriteFile(filepath.Join(e.vars["OFFICINA_RELEASE_DIR"], "deployer.env"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	head := e.git("rev-parse", "HEAD")
	if code, out := e.run("pin-deployer.sh"); code == 0 || !strings.Contains(out, "signature") {
		t.Fatalf("pin-deployer accepted an unsigned digest (exit %d)\n%s", code, out)
	}
	if e.git("rev-parse", "HEAD") != head || e.entry("officina-bootloader") != nil {
		t.Errorf("refused pin changed the repository")
	}
}

func TestMissingContainerfileFailsClearly(t *testing.T) {
	e := newEnv(t)
	e.git("rm", "-q", "cmd/officina-sweeper/Containerfile")
	e.git("commit", "-q", "-s", "-m", "Remove")
	code, out := e.run("release-images.sh")
	if code == 0 || !strings.Contains(out, "cmd/officina-sweeper/Containerfile") {
		t.Fatalf("release-images did not name the missing Containerfile (exit %d)\n%s", code, out)
	}
	if strings.Contains(e.cosignLog(), "officina-sweeper") {
		t.Errorf("signer called for an image that was not built")
	}
}
