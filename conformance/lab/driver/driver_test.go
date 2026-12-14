// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package driver_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/lab/driver"
)

// fakeRunner records every command per host and answers from canned output.
type fakeRunner struct {
	calls   []call
	outputs map[string]string // first argv word after sudo -> output
	fail    error
}

type call struct {
	host string
	argv []string
}

func (f *fakeRunner) Run(_ context.Context, host string, argv []string) ([]byte, error) {
	f.calls = append(f.calls, call{host, append([]string(nil), argv...)})
	if f.fail != nil {
		return nil, f.fail
	}
	for k, v := range f.outputs {
		if strings.Contains(strings.Join(argv, " "), k) {
			return []byte(v), nil
		}
	}
	return nil, nil
}

func (f *fakeRunner) joined() []string {
	var out []string
	for _, c := range f.calls {
		out = append(out, c.host+": "+strings.Join(c.argv, " "))
	}
	return out
}

type fakeExec struct{ calls [][]string }

func (f *fakeExec) run(_ context.Context, argv []string) error {
	f.calls = append(f.calls, append([]string(nil), argv...))
	return nil
}

func testLab(t *testing.T) (*driver.Lab, *fakeRunner, *fakeRunner, *fakeExec) {
	t.Helper()
	f, err := driver.LoadLab("../vmlab/lab.example.yaml")
	if err != nil {
		t.Fatalf("load example lab file: %v", err)
	}
	remote := &fakeRunner{outputs: map[string]string{}}
	local := &fakeRunner{outputs: map[string]string{}}
	ex := &fakeExec{}
	return driver.New(f, remote, local, ex.run), remote, local, ex
}

func TestExampleLabFile(t *testing.T) {
	f, err := driver.LoadLab("../vmlab/lab.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if f.Name == "" || f.DNSZone == "" || f.Registry == "" || f.Config == "" || (f.Target != "" && f.Target != "servers") {
		t.Errorf("incomplete lab file: %+v", f)
	}
	if n := len(f.Servers); n < 3 {
		t.Errorf("servers: got %d, want at least 3", n)
	}
	if f.Power.Off == nil || f.Power.On == nil || f.Power.Revert == nil {
		t.Error("power templates missing")
	}
}

func TestLoadLabRefusesBadFiles(t *testing.T) {
	cases := map[string]string{
		"unknown field": "name: lab1\ndnsZone: lab1.example.org\nregistry: r:5000\nbogus: 1\n",
		// The profile is the lab configuration's, not the lab file's.
		"profile in the lab file": `name: lab1
dnsZone: lab1.example.org
profile: small
registry: r.example.org:5000
access: {user: officina, sshPrivateKey: /k, knownHosts: /h}
servers:
  - {name: a, address: 192.0.2.1, vm: a}
  - {name: b, address: 192.0.2.2, vm: b}
  - {name: c, address: 192.0.2.3, vm: c}
`,
		"two servers": `name: lab1
dnsZone: lab1.example.org
registry: r.example.org:5000
access: {user: officina, sshPrivateKey: /k, knownHosts: /h}
servers:
  - {name: a, address: 192.0.2.1, vm: a}
  - {name: b, address: 192.0.2.2, vm: b}
`,
		"kind target": `name: lab1
dnsZone: lab1.example.org
target: kind
registry: r.example.org:5000
access: {user: officina, sshPrivateKey: /k, knownHosts: /h}
servers:
  - {name: a, address: 192.0.2.1, vm: a}
  - {name: b, address: 192.0.2.2, vm: b}
  - {name: c, address: 192.0.2.3, vm: c}
`,
		"duplicate server": `name: lab1
dnsZone: lab1.example.org
registry: r.example.org:5000
access: {user: officina, sshPrivateKey: /k, knownHosts: /h}
servers:
  - {name: a, address: 192.0.2.1, vm: a}
  - {name: a, address: 192.0.2.2, vm: b}
  - {name: c, address: 192.0.2.3, vm: c}
`,
	}
	for name, doc := range cases {
		if _, err := driver.ParseLab([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestFaultCommands(t *testing.T) {
	lab, remote, _, _ := testLab(t)
	ctx := context.Background()
	srv := lab.File.Servers[0]

	if err := lab.SkewClock(ctx, srv.Name, 6*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := lab.SkewClock(ctx, srv.Name, -3*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := lab.StopTimeService(ctx, srv.Name); err != nil {
		t.Fatal(err)
	}
	if err := lab.StartTimeService(ctx, srv.Name); err != nil {
		t.Fatal(err)
	}
	if err := lab.DeleteFile(ctx, srv.Name, "/var/lib/officina/unseal/key"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		srv.Address + ": sudo date --set=6 seconds",
		srv.Address + ": sudo date --set=-3 seconds",
		srv.Address + ": sudo timedatectl set-ntp false",
		srv.Address + ": sudo timedatectl set-ntp true",
		srv.Address + ": sudo rm -f -- /var/lib/officina/unseal/key",
	}
	if got := remote.joined(); !reflect.DeepEqual(got, want) {
		t.Errorf("commands:\n got %q\nwant %q", got, want)
	}
}

func TestFaultInputsAreValidated(t *testing.T) {
	lab, remote, _, _ := testLab(t)
	ctx := context.Background()
	srv := lab.File.Servers[0].Name
	if err := lab.SkewClock(ctx, "no-such-server", time.Second); err == nil {
		t.Error("unknown server accepted")
	}
	for _, p := range []string{"relative/path", "/tmp/x; reboot", "/", "/a/../etc/passwd", "/a b"} {
		if err := lab.DeleteFile(ctx, srv, p); err == nil {
			t.Errorf("path %q accepted", p)
		}
	}
	for _, target := range []string{"", "bad host", "a;b", "-x"} {
		if err := lab.BlockEgress(ctx, srv, target); err == nil {
			t.Errorf("target %q accepted", target)
		}
	}
	if len(remote.calls) != 0 {
		t.Errorf("commands sent for refused inputs: %q", remote.joined())
	}
}

func TestReboot(t *testing.T) {
	lab, remote, _, _ := testLab(t)
	remote.fail = driver.ErrConnectionLost
	if err := lab.Reboot(context.Background(), lab.File.Servers[1].Name); err != nil {
		t.Fatalf("a dropped connection during reboot is expected: %v", err)
	}
	remote.fail = errors.New("permission denied")
	if err := lab.Reboot(context.Background(), lab.File.Servers[1].Name); err == nil {
		t.Fatal("other errors must be reported")
	}
}

func TestListFiles(t *testing.T) {
	lab, remote, _, _ := testLab(t)
	remote.outputs["find"] = "d 755 4096 /etc\nf 644 12 /etc/hostname\nl 777 7 /etc/localtime\n"
	got, err := lab.ListFiles(context.Background(), lab.File.Servers[0].Name, "/etc")
	if err != nil {
		t.Fatal(err)
	}
	want := []driver.FileEntry{
		{Type: "d", Mode: "755", Size: 4096, Path: "/etc"},
		{Type: "f", Mode: "644", Size: 12, Path: "/etc/hostname"},
		{Type: "l", Mode: "777", Size: 7, Path: "/etc/localtime"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("entries: got %+v", got)
	}
	argv := remote.calls[0].argv
	if argv[0] != "sudo" || argv[1] != "find" || argv[2] != "/etc" {
		t.Errorf("command: %q", argv)
	}
	if _, err := lab.ListFiles(context.Background(), lab.File.Servers[0].Name); err == nil {
		t.Error("no roots accepted")
	}
}

func TestEgressOnServerAndDeployerHost(t *testing.T) {
	lab, remote, local, _ := testLab(t)
	ctx := context.Background()
	answer := "192.0.2.50 STREAM registry-1.example.org\n192.0.2.50 DGRAM\n2001:db8::50 STREAM\n"
	remote.outputs["getent"] = answer
	local.outputs["getent"] = answer

	srv := lab.File.Servers[2]
	if err := lab.BlockEgress(ctx, srv.Name, "registry-1.example.org"); err != nil {
		t.Fatal(err)
	}
	if err := lab.UnblockEgress(ctx, srv.Name, "registry-1.example.org"); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(remote.joined(), "\n")
	for _, want := range []string{
		srv.Address + ": getent ahosts registry-1.example.org",
		"sudo nft add rule inet officina_fault output ip daddr @blocked4 drop",
		"sudo nft add rule inet officina_fault output ip6 daddr @blocked6 drop",
		"sudo nft add element inet officina_fault blocked4 { 192.0.2.50 }",
		"sudo nft add element inet officina_fault blocked6 { 2001:db8::50 }",
		"sudo nft delete element inet officina_fault blocked4 { 192.0.2.50 }",
		"sudo nft delete element inet officina_fault blocked6 { 2001:db8::50 }",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
	if len(local.calls) != 0 {
		t.Error("server egress block ran on the deployer host")
	}

	before := len(remote.calls)
	if err := lab.BlockEgress(ctx, driver.DeployerHost, "registry-1.example.org"); err != nil {
		t.Fatal(err)
	}
	if len(remote.calls) != before {
		t.Error("deployer host egress block ran on a server")
	}
	if !strings.Contains(strings.Join(local.joined(), "\n"), "sudo nft add element inet officina_fault blocked4 { 192.0.2.50 }") {
		t.Errorf("deployer host commands: %q", local.joined())
	}

	remote.outputs["getent"] = ""
	if err := lab.BlockEgress(ctx, srv.Name, "unresolvable.example.org"); err == nil {
		t.Error("a target that does not resolve must be an error")
	}
}

func TestPowerTemplates(t *testing.T) {
	lab, _, _, ex := testLab(t)
	ctx := context.Background()
	srv := lab.File.Servers[0]
	if err := lab.PowerOff(ctx, srv.Name); err != nil {
		t.Fatal(err)
	}
	if err := lab.PowerOn(ctx, srv.Name); err != nil {
		t.Fatal(err)
	}
	if err := lab.RevertSnapshot(ctx, srv.Name, "empty"); err != nil {
		t.Fatal(err)
	}
	if len(ex.calls) != 3 {
		t.Fatalf("calls: %q", ex.calls)
	}
	for i, c := range ex.calls {
		joined := strings.Join(c, " ")
		if strings.Contains(joined, "{{") {
			t.Errorf("call %d not rendered: %q", i, c)
		}
		if !strings.Contains(joined, srv.VM) {
			t.Errorf("call %d does not name the VM %s: %q", i, srv.VM, c)
		}
	}
	if !strings.Contains(strings.Join(ex.calls[2], " "), "empty") {
		t.Errorf("revert does not name the snapshot: %q", ex.calls[2])
	}
	if err := lab.RevertSnapshot(ctx, srv.Name, "bad name;"); err == nil {
		t.Error("bad snapshot name accepted")
	}
}

func TestPowerCycleFallsBackToOffOn(t *testing.T) {
	f, err := driver.LoadLab("../vmlab/lab.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	f.Power.Cycle = nil
	ex := &fakeExec{}
	lab := driver.New(f, &fakeRunner{}, &fakeRunner{}, ex.run)
	if err := lab.PowerCycle(context.Background(), f.Servers[0].Name); err != nil {
		t.Fatal(err)
	}
	if len(ex.calls) != 2 {
		t.Fatalf("cycle without template: got %q, want off then on", ex.calls)
	}

	f.Power.Revert = nil
	if err := lab.RevertSnapshot(context.Background(), f.Servers[0].Name, "empty"); err == nil {
		t.Error("revert without a template must be an error")
	}
}

func TestLabImplementsDriver(t *testing.T) {
	var _ driver.Driver = (*driver.Lab)(nil)
}
