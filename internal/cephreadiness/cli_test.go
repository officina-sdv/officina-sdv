// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package cephreadiness

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestObservationCommands(t *testing.T) {
	p, st, s := fixture(t)
	var calls [][]string
	cli := CLI{Binary: "/usr/bin/ceph", ConfigPath: "/run/ceph/ceph.conf", KeyringPath: "/run/ceph/keyring", Run: func(_ context.Context, name string, args []string) ([]byte, error) {
		if name != "/usr/bin/ceph" {
			t.Fatal(name)
		}
		calls = append(calls, slices.Clone(args))
		if len(calls) == 2 {
			return s.Status, nil
		}
		return s.Before, nil
	}}
	sample, e := cli.Sample(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	if len(calls) != 3 {
		t.Fatalf("calls=%v", calls)
	}
	for i, args := range calls {
		want := []string{"--conf", "/run/ceph/ceph.conf", "--keyring", "/run/ceph/keyring", "--name", "client.officina-readiness", "--format=json"}
		if i == 1 {
			want = append(want, "status")
		} else {
			want = append(want, "osd", "dump")
		}
		if !slices.Equal(args, want) {
			t.Fatalf("argv=%v want=%v", args, want)
		}
	}
	if _, e := Observe(p, st, sample); e != nil {
		t.Fatal(e)
	}
	for _, failAt := range []int{1, 2, 3} {
		calls = nil
		cli.Run = func(_ context.Context, _ string, args []string) ([]byte, error) {
			calls = append(calls, args)
			if len(calls) == failAt {
				return nil, fmt.Errorf("sensitive output must not escape")
			}
			return s.Before, nil
		}
		if _, e := cli.Sample(context.Background()); e == nil || strings.Contains(e.Error(), "sensitive") || len(calls) != failAt {
			t.Fatalf("failure calls=%d error=%v", len(calls), e)
		}
	}
}
func TestBoundedCommandCapture(t *testing.T) {
	for _, mode := range []string{"ok", "fail", "stdout", "stderr", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if mode == "timeout" {
				cancel()
				ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
				defer cancel()
			}
			out, e := capture(ctx, os.Args[0], []string{"-test.run=^TestCommandChild$", "--", mode})
			if mode == "ok" {
				if e != nil || string(out) != "fixture" {
					t.Fatalf("out=%q err=%v", out, e)
				}
			} else if e == nil || strings.Contains(e.Error(), "private-canary") {
				t.Fatalf("err=%v", e)
			}
		})
	}
}
func TestCommandChild(t *testing.T) {
	i := slices.Index(os.Args, "--")
	if i < 0 {
		return
	}
	switch os.Args[i+1] {
	case "orphan":
		child := exec.Command(os.Args[0], "-test.run=^TestCommandChild$", "--", "hold")
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		if err := child.Start(); err != nil {
			os.Exit(3)
		}
		if err := os.WriteFile(os.Args[i+2], []byte(strconv.Itoa(child.Process.Pid)), 0600); err != nil {
			os.Exit(4)
		}
	case "hold":
		time.Sleep(30 * time.Second)
	case "timeout":
		time.Sleep(2 * time.Second)
	case "ok":
		fmt.Print("fixture")
	case "fail":
		fmt.Fprint(os.Stderr, "private-canary")
		os.Exit(2)
	case "stdout":
		fmt.Print(strings.Repeat("a", MaxOutputBytes+1))
	case "stderr":
		fmt.Fprint(os.Stderr, strings.Repeat("private-canary", 10000))
	}
	os.Exit(0)
}

func TestExitedParentDoesNotLeaveRunningDescendant(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child-pid")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := capture(ctx, os.Args[0], []string{"-test.run=^TestCommandChild$", "--", "orphan", pidFile})
	if err == nil {
		t.Fatal("inherited pipe must fail bounded capture")
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(string(raw))
	if err != nil || pid <= 0 {
		t.Fatalf("invalid fixture pid: %q", raw)
	}
	defer func() { _ = syscall.Kill(pid, syscall.SIGKILL) }()
	deadline := time.Now().Add(time.Second)
	for {
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		// A killed orphan may await reaping by PID 1; it must not still execute.
		if os.IsNotExist(err) {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		end := strings.LastIndex(string(stat), ") ")
		if end < 0 {
			t.Fatal("invalid process state")
		}
		if stat[end+2] == 'Z' {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("descendant remains running after bounded capture returned")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
