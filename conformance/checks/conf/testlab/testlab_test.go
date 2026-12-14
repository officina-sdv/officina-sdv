// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package testlab

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
)

const imageContent = "ubuntu cloud image\n"

// fakes writes the workstation tools the forms call: each logs its
// arguments; curl downloads the image and SHA256SUMS of the release unless
// the file named by -z exists already; virsh keeps the defined VMs in a
// state file; kind and lab-runner keep the clusters in another.
type fakes struct {
	t                   *testing.T
	bin, log, vms, kind string
}

func newFakes(t *testing.T, failImage bool, listed bool) *fakes {
	t.Helper()
	f := &fakes{t: t, bin: t.TempDir()}
	f.log, f.vms, f.kind = filepath.Join(f.bin, "calls.log"), filepath.Join(f.bin, "vms.state"), filepath.Join(f.bin, "kind.state")
	sum := sha256.Sum256([]byte(imageContent))
	listedName := ImageFile
	if !listed {
		listedName = "jammy-server-cloudimg-amd64.img"
	}
	failLine := ""
	if failImage {
		failLine = `case "$url" in *.img) echo "curl: (22) The requested URL returned error: 404" >&2; exit 22;; esac`
	}
	write := func(name, body string) {
		script := "#!/bin/sh\nprintf '%s %s\\n' '" + name + "' \"$*\" >> '" + f.log + "'\n" + body + "\n"
		if err := os.WriteFile(filepath.Join(f.bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("curl", `out=""; since=""; url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift ;;
    -z) since="$2"; shift ;;
    -O) ;;
    -*) ;;
    *) url="$1" ;;
  esac
  shift
done
`+failLine+`
[ -n "$out" ] || out=$(basename "$url")
if [ -n "$since" ] && [ -e "$since" ]; then echo "skip $url" >> '`+f.log+`'; exit 0; fi
case "$url" in
  */SHA256SUMS) printf '%s *%s\n' '`+hex.EncodeToString(sum[:])+`' '`+listedName+`' > "$out" ;;
  *) printf '%s' '`+imageContent+`' > "$out"; echo "download $url" >> '`+f.log+`' ;;
esac`)
	write("qemu-img", `case "$1" in --version) echo "qemu-img version 9.2.1";; create) for a; do last="$a"; done; : ;; esac
for a; do case "$a" in *.qcow2) touch "$a";; esac; done`)
	write("virt-install", `[ "$1" = "--version" ] && { echo 5.0.0; exit 0; }
name=""; while [ $# -gt 0 ]; do [ "$1" = "--name" ] && name="$2"; shift; done
echo "$name" >> '`+f.vms+`'`)
	write("virsh", `case "$1" in
  --version) echo 11.0.0 ;;
  undefine) grep -vx "$2" '`+f.vms+`' > '`+f.vms+`.tmp'; mv '`+f.vms+`.tmp' '`+f.vms+`'
    for d in "$(pwd)"/*.qcow2; do [ -e "$d" ] && rm -f "$d"; done ;;
  list) cat '`+f.vms+`' 2>/dev/null ;;
esac`)
	write("kind", `case "$1" in
  version) echo "kind v0.31.0 go1.25 linux/amd64" ;;
  get) [ "$2" = kubeconfig ] && printf 'apiVersion: v1\nkind: Config\n' ;;
esac`)
	write("losetup", `[ "$1" = "--version" ] && echo "losetup from util-linux 2.41"`)
	write("lab-runner", `case "$2" in
  create) echo "officina-lab0-test" >> '`+f.kind+`' ;;
  delete) : > '`+f.kind+`' ;;
esac`)
	return f
}

func (f *fakes) calls() []string {
	data, err := os.ReadFile(f.log)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func (f *fakes) called(prefix string) bool {
	return slices.ContainsFunc(f.calls(), func(c string) bool { return strings.HasPrefix(c, prefix) })
}

func (f *fakes) state(p string) string {
	data, _ := os.ReadFile(p)
	return strings.TrimSpace(string(data))
}

// planner stands for the deployer: plan exits 2 for a small profile without
// conformance and 3 when the recorded profile differs.
func planner(ctx context.Context, cfg []byte, recorded map[string]string) (int, error) {
	if strings.Contains(string(cfg), "profile: small") && !strings.Contains(string(cfg), "enabled: true") {
		return 2, nil
	}
	if p := recorded["profile"]; p != "" && !strings.Contains(string(cfg), "profile: "+p) {
		return 3, nil
	}
	return 0, nil
}

func serverOptions(t *testing.T, f *fakes) Options {
	t.Helper()
	dir := t.TempDir()
	return Options{
		Target: checks.TargetServers,
		Image:  filepath.Join(dir, ImageFile),
		RunDir: t.TempDir(),
		Path:   f.bin,
		RunID:  "01jbq5x3z9",
		Plan:   planner,
		Partitions: func(_ context.Context, vm string) ([]string, error) {
			return []string{"officina-data", "officina-ceph"}, nil
		},
	}
}

func evaluate(t *testing.T, o Options) checks.Report {
	t.Helper()
	rep, err := Evaluate(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func forms(rep checks.Report) []string {
	v, _ := rep.Details[confkit.DocsDetail].([]string)
	return v
}

// notImplemented is the observation of the scenario while its run is the
// stub that reports fail.
const notImplemented = Name + " is not implemented yet"

// pending skips a test of the scenario's run for as long as the run is the
// stub: a known, named gap, not a defect of what exists. It reads the stub's
// own report, so the tests run again, unchanged, as soon as the scenario is
// implemented.
func pending(t *testing.T) {
	t.Helper()
	rep, err := Evaluate(context.Background(), Options{})
	if err == nil && rep.Verdict == checks.Fail && slices.Contains(rep.Observations, notImplemented) {
		t.Skip("known gap: " + notImplemented + " (it reports fail on a lab); this test runs once it is")
	}
}

// With no inputs the scenario never passes: as the stub it reports fail and
// says that it is not implemented, so a lab run cannot take it for done.
func TestRunWithoutInputsDoesNotPass(t *testing.T) {
	for _, target := range []string{checks.TargetServers, checks.TargetKind} {
		rep, err := Evaluate(context.Background(), Options{Target: target})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Verdict != checks.Fail || len(rep.Observations) == 0 {
			t.Errorf("%s: verdict %s %v, want fail with a reason", target, rep.Verdict, rep.Observations)
		}
	}
}

func TestDeclaredForms(t *testing.T) {
	if Name != "conf.test-lab" {
		t.Errorf("name %q", Name)
	}
	if !slices.Equal(DocsCommands, append(slices.Clone(ServerForms), KindForms...)) {
		t.Errorf("DocsCommands %v", DocsCommands)
	}
	for _, want := range []string{"sha256sum -c", "curl -fsSL -z", "SHA256SUMS", "qemu-img create", "virt-install --import",
		"virsh snapshot-create-as", "virsh snapshot-revert"} {
		if !slices.ContainsFunc(ServerForms, func(f string) bool { return strings.Contains(f, want) }) {
			t.Errorf("no server form with %q: %v", want, ServerForms)
		}
	}
	for _, want := range []string{"lab-runner kind create", "kind get kubeconfig", "lab-runner kind delete"} {
		if !slices.ContainsFunc(KindForms, func(f string) bool { return strings.Contains(f, want) }) {
			t.Errorf("no kind form with %q: %v", want, KindForms)
		}
	}
	for _, f := range ServerForms {
		if strings.Contains(f, "/current/") {
			t.Errorf("form %q downloads from current/, not from a dated release", f)
		}
	}
}

func TestServersRunEveryForm(t *testing.T) {
	pending(t)
	f := newFakes(t, false, true)
	o := serverOptions(t, f)
	rep := evaluate(t, o)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v\ncalls %v", rep.Verdict, rep.Observations, f.calls())
	}
	if got := forms(rep); !slices.Equal(got, ServerForms) {
		t.Errorf("docsCommands %v, want %v", got, ServerForms)
	}
	var img struct {
		File, SHA256, SumsURL string
	}
	b, _ := json.Marshal(rep.Details["testLabImage"])
	_ = json.Unmarshal(b, &img)
	sum := sha256.Sum256([]byte(imageContent))
	if img.File != ImageFile || img.SHA256 != hex.EncodeToString(sum[:]) ||
		!strings.HasPrefix(img.SumsURL, "https://cloud-images.ubuntu.com/releases/noble/release-") || !strings.HasSuffix(img.SumsURL, "/SHA256SUMS") {
		t.Errorf("testLabImage %s", b)
	}
	tools, _ := rep.Details["toolVersions"].(map[string]string)
	for _, tool := range []string{"qemu-img", "virt-install", "virsh"} {
		if tools[tool] == "" {
			t.Errorf("toolVersions %v lack %s", tools, tool)
		}
	}
	// The throwaway VM is gone and nothing is left in the run directory.
	if vms := f.state(f.vms); vms != "" {
		t.Errorf("VMs left: %q", vms)
	}
	if entries, _ := os.ReadDir(o.RunDir); len(entries) != 0 {
		t.Errorf("files left in the run directory: %v", entries)
	}
	// The snapshot was taken and reverted on the throwaway VM.
	if !f.called("virsh snapshot-create-as") || !f.called("virsh snapshot-revert") {
		t.Errorf("snapshot forms not run: %v", f.calls())
	}
}

// curl -z skips an image that is already there and unchanged.
func TestUnchangedImageIsNotDownloadedAgain(t *testing.T) {
	pending(t)
	f := newFakes(t, false, true)
	o := serverOptions(t, f)
	if rep := evaluate(t, o); rep.Verdict != checks.Pass {
		t.Fatalf("first run: %v", rep.Observations)
	}
	if rep := evaluate(t, o); rep.Verdict != checks.Pass {
		t.Fatalf("second run: %v", rep.Observations)
	}
	downloads := 0
	for _, c := range f.calls() {
		if strings.HasPrefix(c, "download ") && strings.HasSuffix(c, ImageFile) {
			downloads++
		}
	}
	if downloads != 1 || !f.called("skip ") {
		t.Errorf("%d image downloads, want 1 and a skip: %v", downloads, f.calls())
	}
}

func TestDownloadProblemsCreateNothing(t *testing.T) {
	pending(t)
	cases := map[string]struct {
		fail, listed bool
		image        bool
		want         string
	}{
		"download fails":   {true, true, true, ImageFile},
		"image not listed": {false, false, true, "SHA256SUMS"},
		"option missing":   {false, true, false, "test-lab-image"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFakes(t, c.fail, c.listed)
			o := serverOptions(t, f)
			if !c.image {
				o.Image = ""
			}
			rep := evaluate(t, o)
			if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
				t.Fatalf("verdict %s %v, want fail naming %q", rep.Verdict, rep.Observations, c.want)
			}
			if f.called("qemu-img create") || f.called("virt-install") {
				t.Errorf("created a VM after a failed download: %v", f.calls())
			}
		})
	}
}

func TestKindRunsTheKindForms(t *testing.T) {
	pending(t)
	f := newFakes(t, false, true)
	o := serverOptions(t, f)
	o.Target = checks.TargetKind
	o.Image = ""
	o.LabFile = filepath.Join(t.TempDir(), "kind-lab.yaml")
	rep := evaluate(t, o)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v\ncalls %v", rep.Verdict, rep.Observations, f.calls())
	}
	if got := forms(rep); !slices.Equal(got, KindForms) {
		t.Errorf("docsCommands %v, want %v", got, KindForms)
	}
	tools, _ := rep.Details["toolVersions"].(map[string]string)
	if tools["kind"] == "" || tools["losetup"] == "" {
		t.Errorf("toolVersions %v", tools)
	}
	if cl := f.state(f.kind); cl != "" {
		t.Errorf("throwaway cluster left: %q", cl)
	}
	if f.called("virt-install") || f.called("curl") {
		t.Errorf("server forms run on kind: %v", f.calls())
	}
}

// The two plan refusals of the profile: exit 2 for small without
// conformance, exit 3 for a changed profile.
func TestPlanRefusals(t *testing.T) {
	pending(t)
	f := newFakes(t, false, true)
	o := serverOptions(t, f)
	rep := evaluate(t, o)
	if rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s: %v", rep.Verdict, rep.Observations)
	}
	o.Plan = func(context.Context, []byte, map[string]string) (int, error) { return 0, nil }
	rep = evaluate(t, o)
	if rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), "profile") {
		t.Errorf("a plan that accepts both: verdict %s %v, want fail", rep.Verdict, rep.Observations)
	}
}
