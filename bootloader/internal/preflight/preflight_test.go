// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package preflight_test

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/preflight"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote/remotetest"
	"github.com/officina-sdv/officina-sdv/conformance/testdata/secrets"
)

// The preflight reads each fact with its own read-only command, so that the
// fake answers each one separately:
//
//	cat /etc/os-release
//	uname -r
//	nproc
//	cat /proc/meminfo
//	lsblk -J -b -o NAME,SIZE,TYPE,TRAN,FSTYPE,PARTLABEL,MOUNTPOINT
//	ip -j ...                             (to find the interface that holds the server address)
//	cat /sys/class/net/<interface>/speed
//	timedatectl show -p NTPSynchronized --value
//	date +%s.%N
//
// Servers are reached by their configured address.

const (
	zone    = "lab1.example.org"
	ingress = "192.0.2.10"
	gib     = int64(1) << 30
)

var (
	now     = time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	servers = []struct{ host, addr string }{
		{"node1", "192.0.2.11"}, {"node2", "192.0.2.12"}, {"node3", "192.0.2.13"},
	}
	allResults = []string{
		"preflight.reachability", "preflight.os", "preflight.hardware", "preflight.partitions",
		"preflight.dns", "preflight.ca", "preflight.clock", "preflight.timesync", "preflight.secret-files",
	}
)

// disk is one block device of the lsblk answer.
type disk struct {
	name, tran string
	size       int64
	parts      []part
}

type part struct {
	name, fstype, label, mount string
	size                       int64
}

// facts are the answers of one server.
type facts struct {
	osRelease, kernel string
	cores             int
	memKiB            int64
	disks             []disk
	speedMbps         int
	ntp               string
	offset            time.Duration
}

func goodFacts() facts {
	return facts{
		osRelease: "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n",
		kernel:    "6.8.0-45-generic",
		cores:     32,
		memKiB:    128 * 1024 * 1024,
		disks: []disk{
			{name: "nvme0n1", tran: "nvme", size: 256 * gib, parts: []part{
				{name: "nvme0n1p1", fstype: "vfat", label: "EFI", mount: "/boot/efi", size: gib},
				{name: "nvme0n1p2", fstype: "ext4", mount: "/", size: 200 * gib},
			}},
			{name: "nvme1n1", tran: "nvme", size: 512 * gib, parts: []part{
				{name: "nvme1n1p1", fstype: "xfs", label: "officina-data", mount: "/var/lib/officina", size: 400 * gib},
			}},
			{name: "nvme2n1", tran: "nvme", size: 1024 * gib, parts: []part{
				{name: "nvme2n1p1", label: "officina-ceph", size: 600 * gib},
			}},
		},
		speedMbps: 25000,
		ntp:       "yes",
	}
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (f facts) lsblk() string {
	var devs []any
	for _, d := range f.disks {
		var children []any
		for _, p := range d.parts {
			children = append(children, map[string]any{
				"name": p.name, "size": p.size, "type": "part", "tran": nil,
				"fstype": nullable(p.fstype), "partlabel": nullable(p.label), "mountpoint": nullable(p.mount),
			})
		}
		devs = append(devs, map[string]any{
			"name": d.name, "size": d.size, "type": "disk", "tran": nullable(d.tran),
			"fstype": nil, "partlabel": nil, "mountpoint": nil, "children": children,
		})
	}
	out, _ := json.Marshal(map[string]any{"blockdevices": devs})
	return string(out)
}

// lab is the environment of one preflight run.
type lab struct {
	t        *testing.T
	ssh      *remotetest.Fake
	facts    map[string]facts
	resolver fakeResolver
	kube     kubernetes.Interface
	root     string
	stateDir string
	fx       *secrets.Fixtures
	cfg      *config.Config
	// profile holds the effective minimums; newLab loads the minimum
	// profile of the repository.
	profile *config.Profile
}

func newLab(t *testing.T) *lab {
	t.Helper()
	fx, err := secrets.Generate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	l := &lab{t: t, ssh: &remotetest.Fake{}, facts: map[string]facts{}, fx: fx,
		root: t.TempDir(), stateDir: t.TempDir(), resolver: fakeResolver{}}
	for _, s := range servers {
		l.facts[s.host] = goodFacts()
	}
	l.facts["node2"] = withOS(l.facts["node2"], "NAME=\"Red Hat Enterprise Linux\"\nID=\"rhel\"\nVERSION_ID=\"9.4\"\n", "5.14.0-427.13.1.el9_4.x86_64")
	l.facts["node3"] = withOS(l.facts["node3"], "NAME=\"Rocky Linux\"\nID=\"rocky\"\nVERSION_ID=\"9.4\"\n", "5.14.0-427.13.1.el9_4.x86_64")
	l.useCA(fx.CACert, fx.CAKey)
	l.place(fx.SSHKey, "run/secrets/officina/ssh_ed25519", 0o600)
	if err := os.WriteFile(filepath.Join(l.root, "etc/officina/known_hosts"), []byte("192.0.2.11 "+fx.SSHPublicKey), 0o644); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("../../../conformance/testdata/config/valid/lab.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if l.cfg, err = config.Load(data, config.Defaults{GitRevision: strings.Repeat("a", 40)}); err != nil {
		t.Fatal(err)
	}
	if l.profile, err = config.LoadProfile("../../../charts/officina-sdv/profiles", config.ProfileMinimum); err != nil {
		t.Fatal(err)
	}
	return l
}

func withOS(f facts, osRelease, kernel string) facts {
	f.osRelease, f.kernel = osRelease, kernel
	return f
}

func (l *lab) place(from, rel string, mode os.FileMode) {
	l.t.Helper()
	data, err := os.ReadFile(from)
	if err != nil {
		l.t.Fatal(err)
	}
	p := filepath.Join(l.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(p, data, mode); err != nil {
		l.t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		l.t.Fatal(err)
	}
}

func (l *lab) useCA(cert, key string) {
	l.place(cert, "etc/officina/ca.crt", 0o644)
	l.place(key, "run/secrets/officina/ca.key", 0o600)
}

// script registers every server's answers on the SSH fake.
func (l *lab) script() {
	for _, s := range servers {
		f := l.facts[s.host]
		h := s.addr
		l.ssh.OnStdout(h, `^cat /etc/os-release$`, f.osRelease)
		l.ssh.OnStdout(h, `^uname -r$`, f.kernel+"\n")
		l.ssh.OnStdout(h, `^nproc$`, fmt.Sprintf("%d\n", f.cores))
		l.ssh.OnStdout(h, `^cat /proc/meminfo$`, fmt.Sprintf("MemTotal:       %d kB\nMemFree:        1024 kB\n", f.memKiB))
		l.ssh.OnStdout(h, `^lsblk `, f.lsblk())
		l.ssh.OnStdout(h, `/sys/class/net/.*/speed`, fmt.Sprintf("%d\n", f.speedMbps))
		// Answers both "ip -j addr show" and "ip -j route get" shapes.
		l.ssh.OnStdout(h, `^ip -j `, `[{"ifname":"eth0","dev":"eth0","prefsrc":"`+s.addr+
			`","addr_info":[{"family":"inet","local":"`+s.addr+`","prefixlen":24}]}]`)
		l.ssh.OnStdout(h, `^timedatectl show -p NTPSynchronized --value$`, f.ntp+"\n")
		t := now.Add(f.offset)
		l.ssh.OnStdout(h, `^date \+%s\.%N$`, fmt.Sprintf("%d.%09d\n", t.Unix(), t.Nanosecond()))
	}
}

type fakeResolver map[string][]string

func (r fakeResolver) LookupHost(_ context.Context, name string) ([]string, error) {
	if a, ok := r[name]; ok {
		return a, nil
	}
	if strings.HasSuffix(name, "."+zone) {
		return []string{ingress}, nil
	}
	return nil, fmt.Errorf("lookup %s: no such host", name)
}

func (l *lab) run() *preflight.Report {
	l.t.Helper()
	l.script()
	rep, err := preflight.Run(context.Background(), preflight.Options{
		Config:    l.cfg,
		Profile:   l.profile,
		Transport: l.ssh,
		Kube:      l.kube,
		Resolver:  l.resolver,
		Now:       func() time.Time { return now },
		FileRoot:  l.root,
		StateDir:  l.stateDir,
	})
	if err != nil {
		l.t.Fatalf("preflight: %v", err)
	}
	// The preflight never writes on a server.
	if w := l.ssh.Writes(); len(w) != 0 {
		l.t.Fatalf("preflight wrote on a server: %+v", w)
	}
	for _, c := range l.ssh.Calls() {
		if strings.Contains(c.Cmd, "rke2.yaml") || len(c.Stdin) != 0 {
			l.t.Errorf("unexpected command: %+v", c)
		}
	}
	return rep
}

func result(t *testing.T, rep *preflight.Report, name string) preflight.Result {
	t.Helper()
	for _, r := range rep.Results {
		if r.Name == name {
			return r
		}
	}
	t.Fatalf("no result %s in %+v", name, rep.Results)
	return preflight.Result{}
}

func detailsText(r preflight.Result) string {
	b, _ := json.Marshal(r.Details)
	return string(b)
}

func requireVerdict(t *testing.T, rep *preflight.Report, name, verdict string, mentions ...string) {
	t.Helper()
	r := result(t, rep, name)
	if r.Verdict != verdict {
		t.Fatalf("%s: verdict %q, want %q (details %s)", name, r.Verdict, verdict, detailsText(r))
	}
	text := detailsText(r)
	for _, m := range mentions {
		if !strings.Contains(text, m) {
			t.Errorf("%s: details %s do not name %q", name, text, m)
		}
	}
}

func warning(rep *preflight.Report, name string) (preflight.Warning, bool) {
	for _, w := range rep.Warnings {
		if w.Name == name {
			return w, true
		}
	}
	return preflight.Warning{}, false
}

func blocker(rep *preflight.Report, name string) (preflight.Blocker, bool) {
	for _, b := range rep.ApplyBlockers {
		if b.Name == name {
			return b, true
		}
	}
	return preflight.Blocker{}, false
}

func TestHealthyLabPasses(t *testing.T) {
	l := newLab(t)
	rep := l.run()
	var names []string
	for _, r := range rep.Results {
		names = append(names, r.Name)
		if r.Verdict != preflight.Pass {
			t.Errorf("%s: %s %s", r.Name, r.Verdict, detailsText(r))
		}
	}
	for _, n := range allResults {
		if !slices.Contains(names, n) {
			t.Errorf("result %s missing", n)
		}
	}
	if len(rep.Warnings) != 0 || len(rep.ApplyBlockers) != 0 {
		t.Errorf("warnings %+v blockers %+v", rep.Warnings, rep.ApplyBlockers)
	}
	if rep.ExitCode() != 0 {
		t.Errorf("exit %d", rep.ExitCode())
	}
}

func TestClock(t *testing.T) {
	cases := []struct {
		name    string
		offset  time.Duration
		verdict string
		warn    bool
		block   bool
		shown   string
	}{
		{"one second passes", time.Second, preflight.Pass, false, false, ""},
		{"above one second warns", 2500 * time.Millisecond, preflight.Warn, true, false, "2.5"},
		{"above five seconds blocks", 6200 * time.Millisecond, preflight.Fail, false, true, "6.2"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := newLab(t)
			f := l.facts["node2"]
			f.offset = c.offset
			l.facts["node2"] = f
			rep := l.run()
			requireVerdict(t, rep, "preflight.clock", c.verdict)
			w, warned := warning(rep, "preflight.clock")
			if warned != c.warn {
				t.Errorf("warning %v, want %v (%+v)", warned, c.warn, rep.Warnings)
			}
			if warned && (!strings.Contains(w.Message, "node2") || !strings.Contains(w.Message, c.shown)) {
				t.Errorf("warning %q does not name the server and the offset %s s", w.Message, c.shown)
			}
			b, blocked := blocker(rep, "preflight.clock")
			if blocked != c.block {
				t.Errorf("blocker %v, want %v (%+v)", blocked, c.block, rep.ApplyBlockers)
			}
			if blocked && (!strings.Contains(b.Reason, "node2") || !strings.Contains(b.Reason, c.shown)) {
				t.Errorf("blocker %q does not name the server and the offset %s s", b.Reason, c.shown)
			}
			want := 0
			if c.block {
				want = 3
			}
			if rep.ExitCode() != want {
				t.Errorf("exit %d, want %d", rep.ExitCode(), want)
			}
		})
	}
}

func TestTimeSyncNotRunningBlocks(t *testing.T) {
	l := newLab(t)
	f := l.facts["node3"]
	f.ntp = "no"
	l.facts["node3"] = f
	rep := l.run()
	requireVerdict(t, rep, "preflight.timesync", preflight.Fail, "node3")
	b, ok := blocker(rep, "preflight.timesync")
	if !ok || !strings.Contains(b.Reason, "node3") {
		t.Fatalf("blocker: %+v", rep.ApplyBlockers)
	}
	if rep.ExitCode() != 3 {
		t.Errorf("exit %d, want 3", rep.ExitCode())
	}
}

func TestMinimumProfile(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*facts)
		result  string
		verdict string
		mention []string
	}{
		{"15 cores", func(f *facts) { f.cores = 15 }, "preflight.hardware", preflight.Fail, []string{"node2"}},
		{"32 GiB memory", func(f *facts) { f.memKiB = 32 * 1024 * 1024 }, "preflight.hardware", preflight.Fail, []string{"node2"}},
		// Memory is compared with MemTotal: a 64 GiB server reports about
		// 62.7 GiB and passes (TestMinimumMemoryIsMemTotal); 61.9 GiB does not.
		{"61.9 GiB MemTotal", func(f *facts) { f.memKiB = 64906854 }, "preflight.hardware", preflight.Fail, []string{"node2", "61.9 GiB", "at least 62 GiB"}},
		{"Debian is not supported", func(f *facts) {
			f.osRelease = "NAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID=\"12\"\n"
		}, "preflight.os", preflight.Fail, []string{"node2"}},
		{"Ubuntu 22.04 is not supported", func(f *facts) {
			f.osRelease = "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"22.04\"\n"
		}, "preflight.os", preflight.Fail, []string{"node2"}},
		{"kernel below 5.14", func(f *facts) { f.kernel = "5.10.0-28-amd64" }, "preflight.os", preflight.Fail, []string{"node2", "5.10"}},
		{"OS partition below 100 GiB", func(f *facts) { f.disks[0].parts[1].size = 80 * gib }, "preflight.partitions", preflight.Fail, []string{"node2"}},
		{"officina-data below 300 GiB", func(f *facts) { f.disks[1].parts[0].size = 200 * gib }, "preflight.partitions", preflight.Fail, []string{"node2", "officina-data"}},
		{"officina-data not mounted", func(f *facts) { f.disks[1].parts[0].mount = "" }, "preflight.partitions", preflight.Fail, []string{"node2", "officina-data", "/var/lib/officina"}},
		{"officina-data mounted elsewhere", func(f *facts) { f.disks[1].parts[0].mount = "/data" }, "preflight.partitions", preflight.Fail, []string{"node2", "officina-data", "/var/lib/officina"}},
		{"officina-data missing", func(f *facts) { f.disks[1].parts[0].label = "data" }, "preflight.partitions", preflight.Fail, []string{"node2", "officina-data"}},
		{"officina-ceph below 500 GiB", func(f *facts) { f.disks[2].parts[0].size = 400 * gib }, "preflight.partitions", preflight.Fail, []string{"node2", "officina-ceph"}},
		{"officina-ceph formatted", func(f *facts) { f.disks[2].parts[0].fstype = "xfs" }, "preflight.partitions", preflight.Fail, []string{"node2", "officina-ceph"}},
		{"officina-ceph mounted", func(f *facts) { f.disks[2].parts[0].mount = "/mnt" }, "preflight.partitions", preflight.Fail, []string{"node2", "officina-ceph"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := newLab(t)
			f := goodFacts()
			c.mutate(&f)
			l.facts["node2"] = f
			rep := l.run()
			requireVerdict(t, rep, c.result, c.verdict, c.mention...)
			if rep.ExitCode() != 3 {
				t.Errorf("exit %d, want 3", rep.ExitCode())
			}
		})
	}
}

// The minimum profile's memory is compared with the total the kernel reports
// (MemTotal): a 64 GiB server reports about 62.7 GiB and must pass, a host
// reporting 61.9 GiB must fail.
func TestMinimumMemoryIsMemTotal(t *testing.T) {
	for _, c := range []struct {
		memKiB int64
		pass   bool
	}{{65745715, true}, {64906854, false}} {
		l := newLab(t)
		f := goodFacts()
		f.memKiB = c.memKiB
		l.facts["node2"] = f
		rep := l.run()
		r := result(t, rep, "preflight.hardware")
		if got := r.Verdict != preflight.Fail; got != c.pass {
			t.Errorf("MemTotal %d kB: verdict %s, want pass %v (%s)", c.memKiB, r.Verdict, c.pass, detailsText(r))
		}
	}
}

func TestHardwareWarnings(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*facts)
		mention []string
	}{
		{"officina-data on a SATA disk", func(f *facts) {
			f.disks[1].name, f.disks[1].tran, f.disks[1].parts[0].name = "sda", "sata", "sda1"
		}, []string{"node2", "sda"}},
		{"officina-ceph on a virtual disk", func(f *facts) {
			f.disks[2].name, f.disks[2].tran, f.disks[2].parts[0].name = "vda", "virtio", "vda1"
		}, []string{"node2", "vda"}},
		{"network below 10 GbE", func(f *facts) { f.speedMbps = 1000 }, []string{"node2"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := newLab(t)
			f := goodFacts()
			c.mutate(&f)
			l.facts["node2"] = f
			rep := l.run()
			requireVerdict(t, rep, "preflight.hardware", preflight.Warn)
			w, ok := warning(rep, "preflight.hardware")
			if !ok {
				t.Fatalf("no preflight.hardware warning: %+v", rep.Warnings)
			}
			for _, m := range c.mention {
				if !strings.Contains(w.Message, m) {
					t.Errorf("warning %q does not name %q", w.Message, m)
				}
			}
			if len(rep.ApplyBlockers) != 0 || rep.ExitCode() != 0 {
				t.Errorf("a warning blocked: %+v exit %d", rep.ApplyBlockers, rep.ExitCode())
			}
		})
	}
}

func TestDNS(t *testing.T) {
	l := newLab(t)
	l.resolver["harbor."+zone] = []string{"192.0.2.99"}
	rep := l.run()
	requireVerdict(t, rep, "preflight.dns", preflight.Fail, "harbor."+zone)
	if rep.ExitCode() != 3 {
		t.Errorf("exit %d, want 3", rep.ExitCode())
	}
	if text := detailsText(result(t, rep, "preflight.dns")); strings.Contains(text, "keycloak."+zone) {
		t.Errorf("a resolving name is reported: %s", text)
	}
}

func TestUnreachableServer(t *testing.T) {
	l := newLab(t)
	l.ssh.Unreachable("192.0.2.13")
	rep := l.run()
	requireVerdict(t, rep, "preflight.reachability", preflight.Fail, "node3")
	if rep.ExitCode() != 3 {
		t.Errorf("exit %d, want 3", rep.ExitCode())
	}
}

func TestCertificateAuthorityRefused(t *testing.T) {
	cases := []struct {
		name      string
		cert, key func(*secrets.Fixtures) string
	}{
		{"expired", func(f *secrets.Fixtures) string { return f.ExpiredCACert }, func(f *secrets.Fixtures) string { return f.ExpiredCAKey }},
		{"not a CA", func(f *secrets.Fixtures) string { return f.LeafCert }, func(f *secrets.Fixtures) string { return f.LeafKey }},
		{"without keyCertSign", func(f *secrets.Fixtures) string { return f.NoKeyCertSignCACert }, func(f *secrets.Fixtures) string { return f.NoKeyCertSignCAKey }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := newLab(t)
			l.useCA(c.cert(l.fx), c.key(l.fx))
			rep := l.run()
			requireVerdict(t, rep, "preflight.ca", preflight.Fail)
			if rep.ExitCode() != 3 {
				t.Errorf("exit %d, want 3", rep.ExitCode())
			}
		})
	}
}

func fingerprints(t *testing.T, certPath string) (certSum, keySum string) {
	t.Helper()
	data, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	c := sha256.Sum256(cert.Raw)
	k := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(c[:]), "sha256:" + hex.EncodeToString(k[:])
}

func labCA(certSum, keySum string) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "officina-gateway", Name: "lab-ca"},
		Data:       map[string]string{"certificateSha256": certSum, "publicKeySha256": keySum},
	}
}

const caChangedMessage = "certificateAuthority: changing the certificate authority of an installed lab is not supported; " +
	"restore the previous CA files, or export the evidence and reset the lab with destroy to install with the new CA"

func TestCertificateAuthorityChange(t *testing.T) {
	cases := []struct {
		name    string
		cm      func(certSum, keySum string) *corev1.ConfigMap
		blocked bool
	}{
		{"fresh lab without ConfigMap", nil, false},
		{"both fingerprints match", func(c, k string) *corev1.ConfigMap { return labCA(c, k) }, false},
		{"certificate changed", func(_, k string) *corev1.ConfigMap { return labCA("sha256:"+strings.Repeat("0", 64), k) }, true},
		{"public key changed", func(c, _ string) *corev1.ConfigMap { return labCA(c, "sha256:"+strings.Repeat("0", 64)) }, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := newLab(t)
			client := fake.NewClientset()
			if c.cm != nil {
				certSum, keySum := fingerprints(t, l.fx.CACert)
				client = fake.NewClientset(c.cm(certSum, keySum))
			}
			l.kube = client
			rep := l.run()
			b, blocked := blocker(rep, "ca.changed")
			if blocked != c.blocked {
				t.Fatalf("ca.changed %v, want %v (%+v)", blocked, c.blocked, rep.ApplyBlockers)
			}
			want := 0
			if c.blocked {
				want = 3
				if b.Reason != caChangedMessage {
					t.Errorf("reason %q, want %q", b.Reason, caChangedMessage)
				}
			}
			if rep.ExitCode() != want {
				t.Errorf("exit %d, want %d", rep.ExitCode(), want)
			}
			// Reading the ConfigMap is the only Kubernetes access; nothing is written.
			for _, a := range client.Actions() {
				if a.GetVerb() != "get" && a.GetVerb() != "list" && a.GetVerb() != "watch" {
					t.Errorf("Kubernetes write: %s %s", a.GetVerb(), a.GetResource().Resource)
				}
			}
		})
	}
}

func TestSecretFilesResult(t *testing.T) {
	l := newLab(t)
	if err := os.Chmod(filepath.Join(l.root, "run/secrets/officina/ssh_ed25519"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep := l.run()
	requireVerdict(t, rep, "preflight.secret-files", preflight.Fail, "access.sshPrivateKey")
	if strings.Contains(detailsText(result(t, rep, "preflight.secret-files")), "PRIVATE KEY") {
		t.Error("secret file content in the details")
	}
}
