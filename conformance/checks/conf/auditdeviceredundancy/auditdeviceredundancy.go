// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package auditdeviceredundancy is the conformance scenario
// conf.audit-device-redundancy: with the audit collector stopped for ten
// minutes, the secret store keeps serving, every request made meanwhile is
// in the file audit stream, and each reaches the audit bucket within five
// minutes of the collector's restart.
package auditdeviceredundancy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Name is the public name of the scenario.
const Name = "conf.audit-device-redundancy"

// Check is the registration of conf.audit-device-redundancy.
var Check = checks.Check{Name: Name, Suite: checks.SuiteConformance, Run: run}

// Timing of the scenario.
type Timing struct {
	Outage   time.Duration // how long the collector is stopped
	Interval time.Duration // time between secret requests
	Arrival  time.Duration // how long a request may take to reach the bucket
	Poll     time.Duration
}

// DefaultTiming is the timing of the scenario on a lab.
var DefaultTiming = Timing{Outage: 10 * time.Minute, Interval: 30 * time.Second, Arrival: 5 * time.Minute, Poll: 15 * time.Second}

// Source drives the lab.
type Source interface {
	// StopCollector stops the audit collector; restore starts it again.
	StopCollector(ctx context.Context) (restore func() error, err error)
	// SecretRequest writes and reads one secret at the path.
	SecretRequest(ctx context.Context, path string) error
	// FileStream reports which paths appear in the file audit stream.
	FileStream(ctx context.Context, paths []string) (map[string]bool, error)
	// Bucket reports which paths appear under audit/secret-store-file/.
	Bucket(ctx context.Context, paths []string) (map[string]bool, error)
}

var newSource = func(ctx context.Context, env *checks.Env) (Source, error) {
	lab, err := confkit.New(env)
	if err != nil {
		return nil, err
	}
	k, err := lab.Kube()
	if err != nil {
		return nil, err
	}
	return &LabSource{Lab: lab, Kube: k, OpenBao: "https://openbao." + env.Lab.DNSZone, HTTP: env.HTTPClient()}, nil
}

func run(ctx context.Context, env *checks.Env) (checks.Report, error) {
	src, err := newSource(ctx, env)
	if err != nil {
		return checks.Report{}, err
	}
	return Evaluate(ctx, src, env.RunID, DefaultTiming)
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// Evaluate stops the collector, makes secret requests, restarts it and
// waits for every request in both streams.
func Evaluate(ctx context.Context, src Source, runID string, t Timing) (checks.Report, error) {
	var p labkit.Problems
	restore, err := src.StopCollector(ctx)
	if err != nil {
		return checks.Report{}, err
	}
	var paths []string
	failed := 0
	deadline := time.Now().Add(t.Outage)
	for i := 0; time.Now().Before(deadline); i++ {
		path := fmt.Sprintf("officina/smoke/audit-redundancy-%s-%d", strings.ToLower(runID), i)
		if err := src.SecretRequest(ctx, path); err != nil {
			failed++
			p.Addf("secret request %d failed during the collector outage: %v", i, err)
		} else {
			paths = append(paths, path)
		}
		if err := sleep(ctx, t.Interval); err != nil {
			_ = restore()
			return checks.Report{}, err
		}
	}
	if err := restore(); err != nil {
		return checks.Report{}, err
	}
	file, err := src.FileStream(ctx, paths)
	if err != nil {
		return checks.Report{}, err
	}
	var inBucket map[string]bool
	arrival := time.Now().Add(t.Arrival)
	for {
		if inBucket, err = src.Bucket(ctx, paths); err != nil {
			return checks.Report{}, err
		}
		if all(inBucket, paths) || time.Now().After(arrival) {
			break
		}
		if err := sleep(ctx, t.Poll); err != nil {
			return checks.Report{}, err
		}
	}
	missingFile, missingBucket := 0, 0
	for _, path := range paths {
		if !file[path] {
			missingFile++
		}
		if !inBucket[path] {
			missingBucket++
		}
	}
	if len(paths) == 0 {
		p.Addf("no secret request succeeded during the outage")
	}
	if missingFile > 0 {
		p.Addf("%d of %d requests are missing from the file audit stream", missingFile, len(paths))
	}
	if missingBucket > 0 {
		p.Addf("%d of %d requests did not reach audit/secret-store-file/ within %s of the restart", missingBucket, len(paths), t.Arrival)
	}
	return p.Report(map[string]any{"requests": len(paths), "failedRequests": failed, "missingFromFile": missingFile, "missingFromBucket": missingBucket}), nil
}

func all(m map[string]bool, keys []string) bool {
	for _, k := range keys {
		if !m[k] {
			return false
		}
	}
	return true
}

// LabSource drives a lab.
type LabSource struct {
	Lab     *confkit.Lab
	Kube    *labkit.Kube
	OpenBao string
	HTTP    *http.Client
	token   string
}

const (
	collectorNamespace = "officina-audit-collector"
	auditApplication   = "audit"
	pausedLabel        = "officina-sdv.github.io/conformance-paused"
)

// StopCollector turns off automated sync of the audit application, so that
// self-heal does not undo the stop, then scales its Deployments to zero and
// keeps its DaemonSets off every node. restore re-enables automated sync,
// which puts the collector back as declared.
func (s *LabSource) StopCollector(ctx context.Context) (func() error, error) {
	apps := s.Kube.Dynamic.Resource(labkit.ApplicationGVR).Namespace("argocd")
	app, err := apps.Get(ctx, auditApplication, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	policy, _, _ := unstructuredNested(app.Object, "spec", "syncPolicy")
	saved, _ := json.Marshal(policy)
	if _, err := apps.Patch(ctx, auditApplication, types.MergePatchType, []byte(`{"spec":{"syncPolicy":{"automated":null}}}`), metav1.PatchOptions{}); err != nil {
		return nil, err
	}
	restore := func() error {
		_, err := apps.Patch(context.WithoutCancel(ctx), auditApplication, types.MergePatchType, []byte(`{"spec":{"syncPolicy":`+string(saved)+`}}`), metav1.PatchOptions{})
		return err
	}
	ds, err := s.Kube.Core.AppsV1().DaemonSets(collectorNamespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, errors.Join(err, restore())
	}
	for _, d := range ds.Items {
		patch := []byte(`{"spec":{"template":{"spec":{"nodeSelector":{"` + pausedLabel + `":"true"}}}}}`)
		if _, err := s.Kube.Core.AppsV1().DaemonSets(collectorNamespace).Patch(ctx, d.Name, types.StrategicMergePatchType, patch, metav1.PatchOptions{}); err != nil {
			return nil, errors.Join(err, restore())
		}
	}
	deps, err := s.Kube.Core.AppsV1().Deployments(collectorNamespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, errors.Join(err, restore())
	}
	for _, d := range deps.Items {
		if err := scaleZero(ctx, s.Kube, d); err != nil {
			return nil, errors.Join(err, restore())
		}
	}
	return restore, nil
}

func scaleZero(ctx context.Context, k *labkit.Kube, d appsv1.Deployment) error {
	_, err := k.Core.AppsV1().Deployments(d.Namespace).Patch(ctx, d.Name, types.MergePatchType, []byte(`{"spec":{"replicas":0}}`), metav1.PatchOptions{})
	return err
}

func unstructuredNested(o map[string]any, fields ...string) (any, bool, error) {
	var cur any = o
	for _, f := range fields {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false, nil
		}
		cur = m[f]
	}
	return cur, cur != nil, nil
}

func (s *LabSource) login(ctx context.Context) error {
	if s.token != "" {
		return nil
	}
	jwt, err := labkit.ServiceAccountToken(ctx, s.Kube, labkit.Account{Namespace: "officina-smoke", Name: "default"}, "openbao", 10*time.Minute)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]string{"role": "officina-smoke", "jwt": jwt})
	var out struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := s.call(ctx, http.MethodPost, "/v1/auth/kubernetes/login", body, &out); err != nil {
		return fmt.Errorf("secret-store login: %w", err)
	}
	s.token = out.Auth.ClientToken
	return nil
}

func (s *LabSource) call(ctx context.Context, method, path string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, s.OpenBao+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if s.token != "" {
		req.Header.Set("X-Vault-Token", s.token)
	}
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return checks.Unreachable("secret store", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s %s: %s", method, path, resp.Status)
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// SecretRequest writes and reads kv/<path> with the smoke role.
func (s *LabSource) SecretRequest(ctx context.Context, path string) error {
	if err := s.login(ctx); err != nil {
		return err
	}
	if err := s.call(ctx, http.MethodPut, "/v1/kv/data/"+path, []byte(`{"data":{"probe":"conf.audit-device-redundancy"}}`), nil); err != nil {
		return err
	}
	return s.call(ctx, http.MethodGet, "/v1/kv/data/"+path, nil, nil)
}

// FileStream searches the file audit log of every OpenBao pod.
func (s *LabSource) FileStream(ctx context.Context, paths []string) (map[string]bool, error) {
	pods, err := s.Kube.Pods(ctx, "openbao")
	if err != nil {
		return nil, err
	}
	found := map[string]bool{}
	for _, p := range pods {
		if !strings.HasPrefix(p.Name, "openbao-") || !labkit.PodReady(p) {
			continue
		}
		for _, path := range paths {
			if found[path] {
				continue
			}
			out, _, _ := s.Kube.Exec(ctx, "openbao", p.Name, "openbao", []string{"grep", "-c", "kv/data/" + path, "/openbao/audit/audit.log"})
			if n := strings.TrimSpace(string(out)); n != "" && n != "0" {
				found[path] = true
			}
		}
	}
	return found, nil
}

// Bucket searches today's batches under audit/secret-store-file/.
func (s *LabSource) Bucket(ctx context.Context, paths []string) (map[string]bool, error) {
	r, err := s.Lab.Reader(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := r.ListKeys(ctx, labkit.AuditBucket, "audit/secret-store-file/"+time.Now().UTC().Format("2006/01/02")+"/")
	if err != nil {
		return nil, err
	}
	found := map[string]bool{}
	for _, k := range keys {
		o, err := r.Get(ctx, labkit.AuditBucket, k, "")
		if err != nil {
			return nil, err
		}
		for _, path := range paths {
			if bytes.Contains(o.Body, []byte("kv/data/"+path)) {
				found[path] = true
			}
		}
	}
	return found, nil
}
