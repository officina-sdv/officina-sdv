// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// A run that is killed while it holds a one-time registry admin password
// cannot clean up: it leaves the lab's scheduled jobs suspended with its
// mark, perhaps a hand-over Secret or a job, and a password that was not
// rotated. plan reports that; apply repairs it before its first stage,
// whether or not the run goes on to the registry.

// leftBehindWarning names the plan's warning about it.
const leftBehindWarning = "registry-admin.interrupted"

// labWriters returns the lab's jobs that replace the registry admin
// password, as this command's session reaches them.
func (s *session) labWriters() *adminWriters {
	w := &adminWriters{
		kube:   func(context.Context) (kubernetes.Interface, error) { return s.kube, nil },
		runID:  s.runID,
		poller: stages.Poller{Timeout: 30 * time.Minute, Interval: 10 * time.Second},
		log:    slog.New(slog.NewTextHandler(s.d.stderr, nil)),
	}
	if s.d.cluster != nil {
		w.dynamic = s.d.cluster.dynamic
	}
	return w
}

// warnLeftBehind adds the plan's warning about what an earlier run left.
// It reads only. A lab that cannot be read for it gets no warning: plan
// does not fail for it.
func (s *session) warnLeftBehind(ctx context.Context, p *planner.Plan) {
	if s.fresh() {
		return
	}
	left, err := s.labWriters().left(ctx)
	if err != nil || left.empty() {
		return
	}
	p.Warnings = append(p.Warnings, planner.Warning{Name: leftBehindWarning, Message: fmt.Sprintf(
		"an earlier run of the deployer was stopped while it held a one-time registry admin password and left: %s; the next apply has the password rotated, resumes what that run suspended and removes what it left, before its first stage",
		left)})
}

// recoverLeftBehind repairs what an earlier run left: it has the passwords
// rotated that the run may have issued, removes its jobs and hand-over
// Secrets and resumes the schedules it suspended. A failure is reported and
// does not stop apply, which may be the repair of its cause; the schedules
// are resumed in any case.
func (s *session) recoverLeftBehind(ctx context.Context) {
	if s.fresh() {
		return
	}
	say := func(format string, args ...any) {
		_, _ = fmt.Fprintf(s.d.stderr, "officina-bootloader: "+format+"\n", args...)
	}
	w := s.labWriters()
	left, err := w.left(ctx)
	if err != nil {
		say("what an earlier run may have left in %s could not be read: %v", handshakeNamespace, err)
		return
	}
	if left.empty() {
		return
	}
	say("an earlier run was stopped while it held a one-time password and left: %s; recovering before stage 1", left)
	for _, account := range left.accounts {
		result := audit.ResultSuccess
		rerr := w.quiet(ctx)
		if rerr == nil {
			rerr = rotateBreakGlass(ctx, s.kube, account, s.runID)
		}
		if rerr != nil {
			result = audit.ResultFailure
			say("the %s password that run may have issued could not be rotated: %v; nobody holds it, and a later rotation replaces it", account, rerr)
		} else {
			say("rotated the %s password that run may have issued", account)
		}
		ev := s.run.Action(s.d.now(), actionRegistryAdminRotation, result, map[string]any{"recovery": true})
		ev.What.Target = account
		s.events = append(s.events, ev)
	}
	if err := w.remove(ctx, left); err != nil {
		say("a hand-over Secret that run left could not be removed: %v", err)
	}
	if err := w.resume(ctx); err != nil {
		say("the scheduled jobs that run suspended could not be resumed: %v", err)
		return
	}
	if len(left.schedules) > 0 {
		say("resumed the scheduled jobs that run suspended")
	}
}
