// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package cephnodeloss is the conformance scenario conf.ceph-node-loss: with
// one server stopped the object store stays writable; with a second stopped
// writes block and nothing is lost; after both restart Ceph reaches
// HEALTH_OK and every evidence and audit object reads back unchanged.
package cephnodeloss

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.ceph-node-loss"

// Check is the registration of conf.ceph-node-loss.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run}

// WriteTimeout bounds each write; a write that does not finish in time counts as blocked.
const WriteTimeout = 2 * time.Minute

// Source drives the lab.
type Source interface {
	Servers() []string
	// Prepare obtains the credentials the scenario needs while the cluster
	// still answers.
	Prepare(ctx context.Context) error
	// Checksums maps every object version of both buckets to its checksum.
	Checksums(ctx context.Context) (map[string]string, error)
	// Write writes one locked test object; an error means it did not complete.
	Write(ctx context.Context, key string) error
	PowerOff(ctx context.Context, server string) error
	PowerOn(ctx context.Context, server string) error
	WaitCephOK(ctx context.Context, timeout time.Duration) (bool, error)
}

var newSource = func(env *checks.Env) (Source, error) {
	lab, err := confkit.New(env)
	if err != nil {
		return nil, err
	}
	return &LabSource{Lab: lab}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src, env.RunID)
}

// Evaluate stops one, then two servers, restarts them and compares checksums.
func Evaluate(ctx context.Context, src Source, runID string) (checks.Report, error) {
	var p labkit.Problems
	servers := src.Servers()
	if len(servers) < 3 {
		return checks.Report{}, fmt.Errorf("the lab has %d servers, want 3", len(servers))
	}
	if err := src.Prepare(ctx); err != nil {
		return checks.Report{}, err
	}
	before, err := src.Checksums(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	first, second := servers[len(servers)-1], servers[len(servers)-2]
	restart := func() error {
		for _, s := range []string{second, first} {
			if err := src.PowerOn(context.WithoutCancel(ctx), s); err != nil {
				return err
			}
		}
		return nil
	}
	if err := src.PowerOff(ctx, first); err != nil {
		return checks.Report{}, err
	}
	oneDown := src.Write(ctx, "smoke/"+runID+"-node-loss-1")
	if oneDown != nil {
		p.Addf("with %s stopped the object store is not writable: %v", first, oneDown)
	}
	if err := src.PowerOff(ctx, second); err != nil {
		_ = restart()
		return checks.Report{}, err
	}
	twoDown := src.Write(ctx, "smoke/"+runID+"-node-loss-2")
	if twoDown == nil {
		p.Addf("with %s and %s stopped a write still completed; writes must block", first, second)
	}
	if err := restart(); err != nil {
		return checks.Report{}, err
	}
	ok, err := src.WaitCephOK(ctx, 45*time.Minute)
	if err != nil {
		return checks.Report{}, err
	}
	if !ok {
		p.Addf("Ceph did not reach HEALTH_OK after both servers restarted")
	}
	after, err := src.Checksums(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	var lost, changed []string
	for k, v := range before {
		switch w, found := after[k]; {
		case !found:
			lost = append(lost, k)
		case w != v:
			changed = append(changed, k)
		}
	}
	sort.Strings(lost)
	sort.Strings(changed)
	for _, k := range lost {
		p.Addf("object version %s is lost", k)
	}
	for _, k := range changed {
		p.Addf("object version %s reads back with another checksum", k)
	}
	return p.Report(map[string]any{
		"writableWithOneDown": oneDown == nil, "blockedWithTwoDown": twoDown != nil, "cephHealthOK": ok,
		"objects": len(before), "lost": len(lost), "changed": len(changed),
	}), nil
}

// LabSource drives a lab.
type LabSource struct {
	Lab    *confkit.Lab
	writer *labkit.S3
}

// Servers returns the server names.
func (s *LabSource) Servers() []string { return s.Lab.Servers() }

// Prepare obtains evidence-writer credentials for the whole scenario.
func (s *LabSource) Prepare(ctx context.Context) error {
	k, err := s.Lab.Kube()
	if err != nil {
		return err
	}
	s.writer, err = labkit.RoleS3(ctx, s.Lab.Env, k, "evidence-writer", time.Hour)
	return err
}

// Checksums reads every object version of both buckets as export-reader.
func (s *LabSource) Checksums(ctx context.Context) (map[string]string, error) {
	r, err := s.Lab.Reader(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, b := range []string{labkit.EvidenceBucket, labkit.AuditBucket} {
		vs, err := r.ListVersions(ctx, b, "")
		if err != nil {
			return nil, err
		}
		for _, v := range vs {
			if v.DeleteMarker {
				continue
			}
			o, err := r.Get(ctx, b, v.Key, v.VersionID)
			if err != nil {
				return nil, err
			}
			out[b+"/"+v.Key+"@"+v.VersionID] = o.ETag + " " + o.Checksum
		}
	}
	return out, nil
}

// Write writes a locked test object within WriteTimeout.
func (s *LabSource) Write(ctx context.Context, key string) error {
	wctx, cancel := context.WithTimeout(ctx, WriteTimeout)
	defer cancel()
	h := labkit.LockHeaders(time.Now().Add(24 * time.Hour))
	h.Set("If-None-Match", "*")
	_, err := s.writer.Put(wctx, labkit.EvidenceBucket, key, []byte("conf.ceph-node-loss\n"), h)
	return err
}

// PowerOff stops a server.
func (s *LabSource) PowerOff(ctx context.Context, server string) error {
	return s.Lab.Driver.PowerOff(ctx, server)
}

// PowerOn starts a server.
func (s *LabSource) PowerOn(ctx context.Context, server string) error {
	return s.Lab.Driver.PowerOn(ctx, server)
}

// WaitCephOK polls the CephCluster health.
func (s *LabSource) WaitCephOK(ctx context.Context, timeout time.Duration) (bool, error) {
	deadline := time.Now().Add(timeout)
	for {
		if k, err := s.Lab.Kube(); err == nil {
			if h, err := confkit.CephHealth(ctx, k); err == nil && h == "HEALTH_OK" {
				return true, nil
			}
		}
		if time.Now().After(deadline) {
			return false, nil
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(30 * time.Second):
		}
	}
}
