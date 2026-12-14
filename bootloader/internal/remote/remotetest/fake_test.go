// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package remotetest_test

import (
	"context"
	"errors"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote/remotetest"
)

func TestIsWrite(t *testing.T) {
	reads := []string{
		"cat /etc/os-release",
		"stat -c %a /var/lib/officina",
		"lsblk -J -b -o NAME,SIZE,TYPE,TRAN,FSTYPE,PARTLABEL",
		"findmnt -J /var/lib/officina",
		"chronyc tracking",
		"systemctl is-active rke2-server",
		"test -e /etc/rancher/rke2/config.yaml 2>/dev/null",
		"getent hosts harbor.lab.example >/dev/null",
		"uname -r && nproc",
		"crictl images -o json",
		"rke2 --version",
	}
	for _, c := range reads {
		if remotetest.IsWrite(c) {
			t.Errorf("read classified as write: %q", c)
		}
	}
	writes := []string{
		"echo x > /etc/foo",
		"echo x >> /var/lib/officina/run.lock",
		"tee /etc/rancher/rke2/config.yaml",
		"mkdir -p /var/lib/officina-bootloader",
		"rm -f /tmp/x",
		"touch /var/lib/officina/.first-plan",
		"apt-get install -y chrony",
		"dnf install -y chrony",
		"dpkg -i x.deb",
		"rpm -Uvh x.rpm",
		"systemctl enable --now rke2-server",
		"sed -i s/a/b/ /etc/x",
		"crictl pull harbor.lab.example/officina-mirror/x@sha256:00",
		"mkfs.xfs /dev/nvme1n1p1",
		"sysctl -w net.ipv4.ip_forward=1",
	}
	for _, c := range writes {
		if !remotetest.IsWrite(c) {
			t.Errorf("write not classified: %q", c)
		}
	}
}

func TestFake(t *testing.T) {
	ctx := context.Background()
	f := (&remotetest.Fake{}).
		OnStdout("", `^uname`, "6.8.0\n").
		OnStdout("s2", `^uname`, "5.15.0\n").
		On("", `^false`, remote.Result{ExitCode: 1}).
		Unreachable("s3")

	if r, err := f.Run(ctx, "s1", "uname -r", nil); err != nil || string(r.Stdout) != "6.8.0\n" {
		t.Errorf("s1: %q %v", r.Stdout, err)
	}
	if r, _ := f.Run(ctx, "s2", "uname -r", nil); string(r.Stdout) != "5.15.0\n" {
		t.Errorf("s2: %q", r.Stdout)
	}
	if r, _ := f.Run(ctx, "s1", "false", nil); r.ExitCode != 1 {
		t.Errorf("exit: %d", r.ExitCode)
	}
	if _, err := f.Run(ctx, "s3", "true", nil); !errors.Is(err, remotetest.ErrUnreachable) {
		t.Errorf("unreachable: %v", err)
	}
	if _, err := f.Run(ctx, "s1", "touch /x", []byte("in")); err != nil {
		t.Fatal(err)
	}
	if n := len(f.Calls()); n != 5 {
		t.Errorf("calls: %d", n)
	}
	if w := f.Writes(); len(w) != 1 || w[0].Cmd != "touch /x" || string(w[0].Stdin) != "in" {
		t.Errorf("writes: %+v", w)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := f.Run(cctx, "s1", "true", nil); err == nil {
		t.Error("cancelled context accepted")
	}
}
