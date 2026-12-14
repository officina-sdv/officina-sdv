// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// LabSource causes and finds events on a running lab. The parts that need
// the identity provider, the secret-store smoke role or the alert commands
// report ErrUnavailable until those exist.
type LabSource struct {
	Kube     *labkit.Kube
	Reader   *labkit.S3 // export-reader: reads the audit bucket
	Probe    *labkit.S3 // worm-probe: delete and overwrite rights on audit/*
	Deployer labkit.Deployer
	Args     []string
	// Poll is the interval between searches; Wait is how long to search.
	Poll, Wait time.Duration
}

// NewLabSource connects to the lab of a run.
func NewLabSource(ctx context.Context, env *checks.Env) (*LabSource, error) {
	k, err := labkit.NewKube(env)
	if err != nil {
		return nil, err
	}
	reader, err := labkit.RoleS3(ctx, env, k, "export-reader", time.Hour)
	if err != nil {
		return nil, err
	}
	probe, err := labkit.RoleS3(ctx, env, k, labkit.ProbeRole, labkit.ProbeSession)
	if err != nil {
		return nil, err
	}
	d, err := labDeployer(env)
	if err != nil {
		return nil, err
	}
	return &LabSource{Kube: k, Reader: reader, Probe: probe, Deployer: d, Args: labkit.OperatorArgs(env), Poll: 15 * time.Second, Wait: MaxLatency}, nil
}

// labDeployer returns the deployer that causes the deployer event, or nil
// while that event is not delivered in this release: the check then needs
// no deployer image.
func labDeployer(env *checks.Env) (labkit.Deployer, error) {
	for _, k := range Kinds("") {
		if k.Source == SourceDeployer && labkit.NotDelivered(Name, PartKind(k)) {
			return nil, nil
		}
	}
	return labkit.NewDeployer(env)
}

func needs(what string) error { return fmt.Errorf("%w: needs %s", ErrUnavailable, what) }

// Cause causes one event of a kind.
func (s *LabSource) Cause(ctx context.Context, k Kind) error {
	switch k.Source {
	case SourceIdentityProvider:
		return needs("the identity provider and its ephemeral smoke users")
	case SourceSecretStore:
		return needs("the secret-store smoke role")
	case SourceDeployer:
		res, err := s.Deployer.Run(ctx, append([]string{"versions"}, s.Args...), nil)
		if err != nil {
			return err
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("deployer versions exited %d", res.ExitCode)
		}
		return nil
	case SourceGitOps:
		patch := []byte(`{"metadata":{"annotations":{"argocd.argoproj.io/refresh":"hard"}},"operation":{"initiatedBy":{"username":"officina-smoke"},"sync":{}}}`)
		_, err := s.Kube.Dynamic.Resource(labkit.ApplicationGVR).Namespace("argocd").Patch(ctx, "officina-smoke", types.MergePatchType, patch, metav1.PatchOptions{})
		return err
	}
	return fmt.Errorf("unknown event source %s", k.Source)
}

// Event is the part of an audit event the check reads.
type Event struct {
	Time   time.Time `json:"time"`
	Source string    `json:"source"`
	Who    struct {
		Username string `json:"username"`
		Verified bool   `json:"verified"`
	} `json:"who"`
	What struct {
		Action string `json:"action"`
		Target string `json:"target"`
	} `json:"what"`
	Result string `json:"result"`
}

// Matches reports whether an event is of the kind and not older than since.
func (e Event) Matches(k Kind, since time.Time) bool {
	return e.Source == k.Source && e.What.Action == k.Action && !e.Time.Before(since) &&
		(k.Target == "" || strings.Contains(e.What.Target, k.Target))
}

// ParseBatch parses one NDJSON batch of audit events.
func ParseBatch(data []byte) []Event {
	var out []Event
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		var e Event
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			out = append(out, e)
		}
	}
	return out
}

func dayPrefix(source string, t time.Time) string {
	return "audit/" + source + "/" + t.UTC().Format("2006/01/02") + "/"
}

// Find searches the audit bucket until the event appears or Wait passes.
func (s *LabSource) Find(ctx context.Context, k Kind, since time.Time) (Found, error) {
	seen := map[string]bool{}
	deadline := since.Add(s.Wait)
	for {
		for _, prefix := range []string{dayPrefix(k.Source, since), dayPrefix(k.Source, time.Now())} {
			keys, err := s.Reader.ListKeys(ctx, labkit.AuditBucket, prefix)
			if err != nil {
				return Found{}, err
			}
			for _, key := range keys {
				if seen[key] {
					continue
				}
				seen[key] = true
				obj, err := s.Reader.Get(ctx, labkit.AuditBucket, key, "")
				if err != nil {
					return Found{}, err
				}
				for _, e := range ParseBatch(obj.Body) {
					if e.Matches(k, since) {
						return Found{Found: true, Latency: time.Since(e.Time), Who: e.Who.Username, What: e.What.Action, When: e.Time,
							Result: e.Result, Verified: e.Who.Verified, Key: key}, nil
					}
				}
			}
		}
		if time.Now().After(deadline) {
			return Found{}, nil
		}
		select {
		case <-ctx.Done():
			return Found{}, ctx.Err()
		case <-time.After(s.Poll):
		}
	}
}

// SecretStoreStreams needs the secret-store smoke role.
func (s *LabSource) SecretStoreStreams(context.Context) (bool, bool, error) {
	return false, false, needs("the secret-store smoke role")
}

// BreakGlass needs the break-glass commands of the identity step.
func (s *LabSource) BreakGlass(context.Context, string) (BreakGlass, error) {
	return BreakGlass{}, needs("the break-glass commands and the identity provider")
}

// UnverifiedAttempt needs a successful device authorization request.
func (s *LabSource) UnverifiedAttempt(context.Context) (Unverified, error) {
	return Unverified{}, needs("a successful device authorization request to the identity provider")
}

// AckSmokeAlert needs a verified officina-admin.
func (s *LabSource) AckSmokeAlert(context.Context) (int, error) {
	return 0, needs("a verified officina-admin to acknowledge alerts")
}

// CanaryFound needs the canary written through the secret-store smoke role.
func (s *LabSource) CanaryFound(context.Context) (bool, error) {
	return false, needs("the secret-store smoke role to write the canary")
}

// AttackEvent proves the delete rights with a delete marker, tries the
// version delete, removes the marker and tries a conditional overwrite.
func (s *LabSource) AttackEvent(ctx context.Context, key string) (Worm, error) {
	var w Worm
	vs, err := s.Probe.ListVersions(ctx, labkit.AuditBucket, key)
	if err != nil {
		return w, err
	}
	version := ""
	for _, v := range vs {
		if v.Key == key && v.IsLatest && !v.DeleteMarker {
			version = v.VersionID
		}
	}
	if version == "" {
		return w, fmt.Errorf("%s has no current version", key)
	}
	base, err := s.Probe.Get(ctx, labkit.AuditBucket, key, version)
	if err != nil {
		return w, err
	}
	marker, err := s.Probe.Delete(ctx, labkit.AuditBucket, key, "", false)
	if err != nil || marker == "" {
		return w, nil
	}
	w.RightsProof = true
	_, err = s.Probe.Delete(ctx, labkit.AuditBucket, key, version, true)
	_, w.DeleteRefused = labkit.Refused(err)
	_, err = s.Probe.Delete(ctx, labkit.AuditBucket, key, marker, false)
	w.MarkerRemoved = err == nil
	h := http.Header{}
	h.Set("If-None-Match", "*")
	_, err = s.Probe.Put(ctx, labkit.AuditBucket, key, []byte("{}\n"), h)
	_, w.OverwriteRefused = labkit.Refused(err)
	after, err := s.Probe.Get(ctx, labkit.AuditBucket, key, version)
	w.RefusedByLock = err == nil && after.ETag == base.ETag && after.Checksum == base.Checksum && after.RetainUntil == base.RetainUntil
	return w, nil
}

// AuditVolumeFreePercent reads the free space of the file audit volume in
// the first ready OpenBao pod.
func (s *LabSource) AuditVolumeFreePercent(ctx context.Context) (float64, error) {
	pods, err := s.Kube.Pods(ctx, "openbao")
	if err != nil {
		return 0, err
	}
	for _, p := range pods {
		if !labkit.PodReady(p) || !strings.HasPrefix(p.Name, "openbao-") {
			continue
		}
		out, _, err := s.Kube.Exec(ctx, "openbao", p.Name, "openbao", []string{"df", "-P", "/openbao/audit"})
		if err != nil {
			return 0, fmt.Errorf("df in %s: %w", p.Name, err)
		}
		return ParseDFFree(out)
	}
	return 0, fmt.Errorf("no ready OpenBao pod")
}

// ParseDFFree returns the free percentage from "df -P" output.
func ParseDFFree(out []byte) (float64, error) {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 2 {
		return 0, fmt.Errorf("unexpected df output")
	}
	f := strings.Fields(lines[len(lines)-1])
	if len(f) < 5 {
		return 0, fmt.Errorf("unexpected df output")
	}
	used, err := strconv.Atoi(strings.TrimSuffix(f[4], "%"))
	if err != nil {
		return 0, fmt.Errorf("unexpected df output: %w", err)
	}
	return float64(100 - used), nil
}

// Now returns the current time.
func (s *LabSource) Now() time.Time { return time.Now() }
