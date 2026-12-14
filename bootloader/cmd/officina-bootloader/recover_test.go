// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// scriptedShares answers the share prompts with fixed lines.
type scriptedShares struct {
	lines []string
	asked []openbao.ShareSet
}

func (s *scriptedShares) ReadShares(_ context.Context, set openbao.ShareSet, _ int) ([]string, error) {
	s.asked = append(s.asked, set)
	return s.lines, nil
}

// openBaoPods places a ready secret store pod on each server and keeps it
// there when the command restarts it.
func (e *labEnv) openBaoPods(t *testing.T) {
	t.Helper()
	for i, node := range []string{"node1", "node2", "node3"} {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "openbao-" + string(rune('0'+i)), Namespace: stages.OpenBaoNamespace,
				Labels: map[string]string{"app.kubernetes.io/name": "openbao", "component": "server"}},
			Spec:   corev1.PodSpec{NodeName: node},
			Status: corev1.PodStatus{Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
		}
		if _, err := e.kube.CoreV1().Pods(stages.OpenBaoNamespace).Create(context.Background(), pod, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	e.kube.PrependReactor("delete", "pods", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, nil })
}

func unsealShares(t *testing.T) ([]byte, []openbao.Share) {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	shares, err := openbao.SplitUnsealKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, shares
}

func (e *labEnv) keyWrites() []string {
	var hosts []string
	for _, c := range e.ssh.Calls() {
		if strings.Contains(c.Cmd, "unseal.key") {
			hosts = append(hosts, c.Host)
		}
	}
	return hosts
}

func TestRecoverUnsealKeyCommand(t *testing.T) {
	saved := recoverPoller
	recoverPoller = stages.Poller{Timeout: time.Second, Interval: 5 * time.Millisecond}
	t.Cleanup(func() { recoverPoller = saved })
	e := newLabEnv(t, "zero-change", false)
	e.openBaoPods(t)
	key, shares := unsealShares(t)
	e.shares = &scriptedShares{lines: []string{shares[0].String(), shares[2].String(), shares[4].String()}}
	r := e.run("recover-unseal-key", "--operator", "jdoe")
	if r.code != exitOK {
		t.Fatalf("exit %d; stderr %s", r.code, r.stderr)
	}
	if got := e.keyWrites(); strings.Join(got, ",") != "192.0.2.11,192.0.2.12,192.0.2.13" {
		t.Errorf("key written to %v, want the first server first", got)
	}
	for _, c := range e.ssh.Calls() {
		if strings.Contains(c.Cmd, "unseal.key") && !bytes.Equal(c.Stdin, key) {
			t.Error("a server got another key")
		}
	}
	for _, s := range shares {
		if strings.Contains(r.stdout+r.stderr, s.Value) {
			t.Error("share material was printed")
		}
	}
	e.requireLocksReleased()
}

func TestRecoverRefusesARecoveryShareCommand(t *testing.T) {
	e := newLabEnv(t, "zero-change", false)
	e.openBaoPods(t)
	_, shares := unsealShares(t)
	recovery := openbao.NewShare(openbao.RecoverySet, 3, shares[2].Value)
	e.shares = &scriptedShares{lines: []string{shares[0].String(), shares[1].String(), recovery.String()}}
	r := e.run("recover-unseal-key", "--operator", "jdoe")
	if r.code != exitInternal || !strings.Contains(r.stderr, "recovery") {
		t.Fatalf("exit %d, stderr %s; want exit 1 naming the recovery set", r.code, r.stderr)
	}
	if len(e.keyWrites()) != 0 {
		t.Errorf("key written to %v", e.keyWrites())
	}
}

func TestRecoverNeedsACluster(t *testing.T) {
	e := newLabEnv(t, "fresh", true)
	if r := e.run("recover-unseal-key", "--operator", "jdoe"); r.code != exitEnvironment {
		t.Fatalf("exit %d, want %d; stderr %s", r.code, exitEnvironment, r.stderr)
	}
}
