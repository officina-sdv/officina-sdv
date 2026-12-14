// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"context"
	"errors"
	"fmt"
	"io"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
)

// unsealKeyWrite replaces the static unseal key file on a server with the
// key read from standard input: mode 0400, owned by the secret store's user,
// written next to the file and renamed over it.
const unsealKeyWrite = `set -e
d=/var/lib/officina/openbao-unseal
sudo install -d -o 100 -g 100 -m 0500 "$d"
sudo sh -c 'umask 0377; cat > /var/lib/officina/openbao-unseal/.unseal.key.new'
sudo chown 100:100 "$d/.unseal.key.new"
sudo mv -f "$d/.unseal.key.new" "$d/unseal.key"`

// WriteUnsealKeyOver places the static unseal key on one server over SSH.
// The key travels only on the SSH session's standard input.
func WriteUnsealKeyOver(ctx context.Context, t remote.Transport, host string, key []byte) error {
	res, err := t.Run(ctx, host, unsealKeyWrite, key)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("write the unseal key on %s: exit %d", host, res.ExitCode)
	}
	return nil
}

// openBaoServerPods lists the secret store's server pods on one node.
func openBaoServerPods(ctx context.Context, kube kubernetes.Interface, node string) ([]corev1.Pod, error) {
	pods, err := kube.CoreV1().Pods(OpenBaoNamespace).List(ctx, metav1.ListOptions{
		LabelSelector: "app.kubernetes.io/name=openbao,component=server",
		FieldSelector: "spec.nodeName=" + node,
	})
	if err != nil {
		return nil, err
	}
	return pods.Items, nil
}

// RestartOpenBaoOn deletes the secret store's server pod on one node; its
// StatefulSet starts it again with the key file now on the node.
func RestartOpenBaoOn(ctx context.Context, kube kubernetes.Interface, node string) error {
	pods, err := openBaoServerPods(ctx, kube, node)
	if err != nil {
		return err
	}
	if len(pods) == 0 {
		return fmt.Errorf("no secret store pod on %s", node)
	}
	for _, p := range pods {
		if err := kube.CoreV1().Pods(OpenBaoNamespace).Delete(ctx, p.Name, metav1.DeleteOptions{}); err != nil {
			return err
		}
	}
	return nil
}

// OpenBaoUnsealedOn waits until the secret store's server pod on one node is
// ready again (its readiness probe passes only when it is unsealed) and
// fails when it does not become ready within the poller's limit.
func OpenBaoUnsealedOn(ctx context.Context, kube kubernetes.Interface, node string, p Poller) (bool, error) {
	err := p.Wait(ctx, "the secret store on "+node+" to unseal", func(ctx context.Context) (bool, string, error) {
		pods, err := openBaoServerPods(ctx, kube, node)
		if err != nil {
			return false, "", err
		}
		for _, pod := range pods {
			if pod.DeletionTimestamp != nil {
				continue
			}
			for _, c := range pod.Status.Conditions {
				if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
					return true, "ready", nil
				}
			}
		}
		return false, "not ready", nil
	})
	if err != nil {
		return false, err
	}
	return true, nil
}

// RecoverUnsealKey rebuilds a lost static unseal key from three unseal-key
// shares typed at the terminal and places it on the servers: first on one
// server, whose secret store must unseal with it, then on the others. The
// key and the shares never reach a log or a file of the deployer.
type RecoverUnsealKey struct {
	// Shares reads the shares at the terminal with prompts naming the set.
	Shares openbao.ShareReader
	// Servers are the lab servers; the first one is tried first.
	Servers []string
	// WriteKey places the key file on one server over SSH.
	WriteKey func(ctx context.Context, server string, key []byte) error
	// RestartOpenBao restarts the secret store pod on one server.
	RestartOpenBao func(ctx context.Context, server string) error
	// Unsealed reports whether the secret store on one server is unsealed.
	Unsealed func(ctx context.Context, server string) (bool, error)
	// Audit records the recovery with its result.
	Audit func(ctx context.Context, result string) error
	Log   io.Writer
}

type recoverError struct{ msg string }

func (e *recoverError) Error() string { return e.msg }

// ExitCode implements the exit status.
func (e *recoverError) ExitCode() int { return exitInternal }

func (r *RecoverUnsealKey) logf(format string, args ...any) {
	if r.Log != nil {
		_, _ = fmt.Fprintf(r.Log, format+"\n", args...)
	}
}

// Run implements the recovery.
func (r *RecoverUnsealKey) Run(ctx context.Context) error {
	err := r.run(ctx)
	result := "success"
	if err != nil {
		result = "failure"
	}
	if r.Audit != nil {
		if aerr := r.Audit(ctx, result); aerr != nil && err == nil {
			err = aerr
		}
	}
	return err
}

func (r *RecoverUnsealKey) run(ctx context.Context) error {
	if len(r.Servers) == 0 || r.Shares == nil || r.WriteKey == nil || r.RestartOpenBao == nil || r.Unsealed == nil {
		return errors.New("recover-unseal-key: a step is missing")
	}
	lines, err := r.Shares.ReadShares(ctx, openbao.UnsealKeySet, openbao.ShareThreshold)
	if err != nil {
		return err
	}
	if len(lines) < openbao.ShareThreshold {
		return &recoverError{fmt.Sprintf("recover-unseal-key needs %d unseal-key shares, got %d", openbao.ShareThreshold, len(lines))}
	}
	key, err := openbao.CombineShares(openbao.UnsealKeySet, lines)
	if err != nil {
		return &recoverError{"recover-unseal-key: " + err.Error()}
	}
	defer clear(key)
	first := r.Servers[0]
	if err := r.WriteKey(ctx, first, key); err != nil {
		return fmt.Errorf("write the key on %s: %w", first, err)
	}
	if err := r.RestartOpenBao(ctx, first); err != nil {
		return fmt.Errorf("restart the secret store on %s: %w", first, err)
	}
	ok, err := r.Unsealed(ctx, first)
	if err != nil {
		return fmt.Errorf("check the secret store on %s: %w", first, err)
	}
	if !ok {
		return &recoverError{fmt.Sprintf("the rebuilt key does not unseal the secret store on %s; the other servers were not changed", first)}
	}
	r.logf("recover-unseal-key: the secret store on %s unseals with the rebuilt key", first)
	for _, s := range r.Servers[1:] {
		if err := r.WriteKey(ctx, s, key); err != nil {
			return fmt.Errorf("write the key on %s: %w", s, err)
		}
		r.logf("recover-unseal-key: key placed on %s", s)
	}
	return nil
}
