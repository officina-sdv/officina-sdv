// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package kindlab

import (
	"context"
	"fmt"
	"strings"
)

// The owner and mode that stage 1 gives OpenBao's unseal key on servers
// (role openbao_unseal_key): OpenBao's user and group, readable by it only.
const (
	OpenBaoUID    = "100"
	UnsealKeyMode = "0400"
	unsealKeyFile = "unseal.key"
)

// UnsealKey gives OpenBao's unseal key on the nodes the owner and mode of
// stage 1 on servers. Stage 1 of apply writes the key as the deployer's
// user into the directory every node mounts; this step runs as root inside
// the control-plane node (the container engine's exec), because the
// workstation user may not change a file's owner, and then checks the owner
// and mode on every node. Before the key exists it changes nothing.
func (r *Runner) UnsealKey(ctx context.Context) error {
	key := unsealOnNodes + "/" + unsealKeyFile
	nodes := r.Lab.Nodes()
	if _, err := r.run(ctx, "engine", "exec", nodes[0], "test", "-f", key); err != nil {
		_, err = fmt.Fprintf(r.stdout(), "no unseal key in %s yet: run this again after stage 1 of apply has written it\n", unsealOnNodes)
		return err
	}
	owner := OpenBaoUID + ":" + OpenBaoUID
	if _, err := r.run(ctx, "engine", "exec", nodes[0], "chown", owner, key); err != nil {
		return err
	}
	if _, err := r.run(ctx, "engine", "exec", nodes[0], "chmod", UnsealKeyMode, key); err != nil {
		return err
	}
	want := owner + " " + strings.TrimPrefix(UnsealKeyMode, "0")
	var wrong []string
	for _, n := range nodes {
		out, err := r.run(ctx, "engine", "exec", n, "stat", "-c", "%u:%g %a", key)
		if err != nil {
			return err
		}
		got := strings.TrimSpace(out)
		if got != want {
			wrong = append(wrong, n+": "+got)
		}
		_, _ = fmt.Fprintf(r.stdout(), "%s %s %s\n", n, key, got)
	}
	if len(wrong) > 0 {
		return fmt.Errorf("unseal key is not %s on %s", want, strings.Join(wrong, ", "))
	}
	return nil
}
