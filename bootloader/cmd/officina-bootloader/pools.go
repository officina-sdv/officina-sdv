// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/remote"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// poolStep returns the stage-1 pool step of an installed lab, or nil on a
// lab without a cluster, where every server joins with the installation.
func poolStep(s *session, t remote.Transport) *stages.PoolStep {
	if s.kube == nil {
		return nil
	}
	return &stages.PoolStep{Servers: stages.PoolServers(s.cfg), Kube: s.kube, Transport: t}
}

// labRegistry checks that the lab registry answers its health endpoint.
func labRegistry(zone, caFile string) func(context.Context) error {
	return func(ctx context.Context) error {
		hc, err := labHTTPClient(caFile)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://harbor."+zone+"/api/v2.0/ping", nil)
		if err != nil {
			return err
		}
		resp, err := hc.Do(req)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("harbor.%s answers %s", zone, resp.Status)
		}
		return nil
	}
}

// addPools adds the node pool changes of an installed lab to the plan: new
// servers, pool moves and removed servers. A new server needs the lab
// registry; while it does not answer, the join is an apply blocker. An
// existing cluster has no servers in the configuration: its nodes and pools
// come with the cluster, so it has no pool changes.
func (s *session) addPools(ctx context.Context, p *planner.Plan) error {
	if s.fresh() || s.cfg.ExistingCluster != nil {
		return nil
	}
	nodes, err := stages.ClusterNodes(ctx, s.kube)
	if err != nil {
		return err
	}
	in := planner.PoolInput{Servers: stages.PoolServers(s.cfg), Nodes: nodes, RegistryReachable: true}
	changes, _, err := planner.Pools(in)
	if err != nil {
		return err
	}
	for _, c := range changes {
		if c.Action == planner.ActionCreate && strings.Count(c.Resource, "/") == 1 && s.d.registry != nil {
			if rerr := s.d.registry(ctx); rerr != nil {
				in.RegistryReachable = false
				_, _ = fmt.Fprintf(s.d.stderr, "officina-bootloader: the lab registry does not answer: %v\n", rerr)
			}
			break
		}
	}
	changes, blockers, err := planner.Pools(in)
	if err != nil {
		return err
	}
	p.Infrastructure.Changes = append(p.Infrastructure.Changes, changes...)
	p.ApplyBlockers = append(p.ApplyBlockers, blockers...)
	p.ChangeCount = len(p.Infrastructure.Changes) + len(p.GitOps.Changes)
	return nil
}
