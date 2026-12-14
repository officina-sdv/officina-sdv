// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package confkit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// Variant returns the lab with the deployer reading a copy of its
// configuration changed by mutate; done removes the copy.
func (l *Lab) Variant(mutate func(cfg map[string]any, dir string) error) (*Lab, func(), error) {
	dir, err := os.MkdirTemp("", "officina-conf-variant-")
	if err != nil {
		return nil, nil, err
	}
	done := func() { _ = os.RemoveAll(dir) }
	fail := func(err error) (*Lab, func(), error) { done(); return nil, nil, err }
	if err := copyTree(l.ConfigDir(), dir); err != nil {
		return fail(err)
	}
	p := filepath.Join(dir, "lab.yaml")
	data, err := os.ReadFile(p) //nolint:gosec // the copied configuration
	if err != nil {
		return fail(err)
	}
	var cfg map[string]any
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return fail(err)
	}
	if err := mutate(cfg, dir); err != nil {
		return fail(err)
	}
	out, err := yaml.Marshal(cfg)
	if err != nil {
		return fail(err)
	}
	if err := os.WriteFile(p, out, 0o600); err != nil {
		return fail(err)
	}
	return l.WithConfigDir(dir), done, nil
}

// WithRevision returns the lab with the deployer using another Git revision
// (a test branch prepared by the maintainer).
func (l *Lab) WithRevision(rev string) (*Lab, func(), error) {
	return l.Variant(func(cfg map[string]any, _ string) error {
		g, _ := cfg["git"].(map[string]any)
		if g == nil {
			g = map[string]any{}
		}
		g["revision"] = rev
		cfg["git"] = g
		return nil
	})
}

func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		b, err := os.ReadFile(p) //nolint:gosec // the lab's configuration directory
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o600)
	})
}

// RecordInfo is the outcome of an installation evidence record.
type RecordInfo struct {
	Key          string `json:"key"`
	Pending      bool   `json:"pending"`
	UploadedLate bool   `json:"uploadedLate"`
	SmokeVerdict string `json:"smokeVerdict"`
	Outcome      struct {
		Result       string `json:"result"`
		StageReached int    `json:"stageReached"`
		ExitCode     int    `json:"exitCode"`
		Reason       string `json:"reason"`
	} `json:"outcome"`
	StartedAt time.Time `json:"startedAt"`
}

// Aborted reports whether the record is an aborted run at a stage with an
// exit status, whose reason names the given text.
func (r *RecordInfo) Aborted(stage, exit int, names string) bool {
	return r != nil && r.Outcome.Result == "aborted" && r.Outcome.StageReached == stage && r.Outcome.ExitCode == exit &&
		r.SmokeVerdict == "fail" && strings.Contains(r.Outcome.Reason, names)
}

// ParseRecord reads the outcome fields of an evidence record.
func ParseRecord(key string, data []byte) (*RecordInfo, error) {
	var raw struct {
		Header struct {
			StartedAt    time.Time `json:"startedAt"`
			UploadedLate bool      `json:"uploadedLate"`
		} `json:"header"`
		Smoke struct {
			Verdict string `json:"verdict"`
		} `json:"smoke"`
		Outcome json.RawMessage `json:"outcome"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("record %s: %w", key, err)
	}
	r := &RecordInfo{Key: key, UploadedLate: raw.Header.UploadedLate, SmokeVerdict: raw.Smoke.Verdict, StartedAt: raw.Header.StartedAt}
	if len(raw.Outcome) > 0 {
		if err := json.Unmarshal(raw.Outcome, &r.Outcome); err != nil {
			return nil, fmt.Errorf("record %s outcome: %w", key, err)
		}
	}
	return r, nil
}

// NewestRecord returns the newest record started at or after since: a
// pending record on the state volume, else the newest stored one.
func (l *Lab) NewestRecord(ctx context.Context, since time.Time) (*RecordInfo, error) {
	pending, err := PendingRecords(l.StateDir())
	if err != nil {
		return nil, err
	}
	var best *RecordInfo
	for _, f := range pending {
		data, err := os.ReadFile(filepath.Join(l.StateDir(), "pending-upload", f)) //nolint:gosec // the state volume
		if err != nil {
			return nil, err
		}
		r, err := ParseRecord(f, data)
		if err != nil {
			continue
		}
		r.Pending = true
		if !r.StartedAt.Before(since) && (best == nil || r.StartedAt.After(best.StartedAt)) {
			best = r
		}
	}
	if best != nil {
		return best, nil
	}
	s3, err := l.Reader(ctx)
	if err != nil {
		return nil, err
	}
	key, _, err := labkit.NewestRecord(ctx, s3, l.File.Name)
	if err != nil || key == "" {
		return nil, err
	}
	obj, err := s3.Get(ctx, labkit.EvidenceBucket, key, "")
	if err != nil {
		return nil, err
	}
	r, err := ParseRecord(key, obj.Body)
	if err != nil || r.StartedAt.Before(since) {
		return nil, err
	}
	return r, nil
}

// Reader returns an object store client acting as export-reader.
func (l *Lab) Reader(ctx context.Context) (*labkit.S3, error) {
	k, err := l.Kube()
	if err != nil {
		return nil, err
	}
	return labkit.RoleS3(ctx, l.Env, k, "export-reader", time.Hour)
}

// PodsUsing lists the pods ("<namespace>/<name>") that run an image of the
// repository (the last path elements of a reference).
func (l *Lab) PodsUsing(ctx context.Context, repository string) ([]string, error) {
	k, err := l.Kube()
	if err != nil {
		var ue *checks.UnreachableError
		if errors.As(err, &ue) {
			return nil, nil
		}
		return nil, err
	}
	pods, err := k.Core.CoreV1().Pods("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	var out []string
	for _, p := range pods.Items {
		for _, c := range append(append([]corev1.Container{}, p.Spec.InitContainers...), p.Spec.Containers...) {
			if strings.Contains(labkit.Repository(c.Image), repository) {
				out = append(out, p.Namespace+"/"+p.Name)
				break
			}
		}
	}
	return out, nil
}
