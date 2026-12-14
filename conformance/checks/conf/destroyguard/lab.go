// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package destroyguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// stateMount is where the deployer container sees its state directory; the
// export goes below it, so it is on a mounted volume.
const stateMount = "/var/lib/officina-bootloader"

// LabSource drives a lab through its deployer.
type LabSource struct {
	Lab *confkit.Lab
	// Before are the servers' file listings taken before the install
	// (the empty-lab snapshot); without them ServersChanged reports
	// ErrUnavailable.
	Before map[string]confkit.ServerSnapshot
}

// ErrUnavailable marks a part that cannot run on this lab yet.
var ErrUnavailable = errors.New("not available on this lab")

// Destroy implements Source.
func (s *LabSource) Destroy(ctx context.Context, args ...string) (labkit.DeployerResult, error) {
	return s.Lab.Run(ctx, nil, append([]string{"destroy"}, args...)...)
}

// LabName implements Source.
func (s *LabSource) LabName() string {
	if s.Lab.File != nil {
		return s.Lab.File.Name
	}
	return ""
}

// ExportDir implements Source.
func (s *LabSource) ExportDir() (string, string, error) {
	name := "export-" + time.Now().UTC().Format("20060102T150405Z")
	host := filepath.Join(s.Lab.StateDir(), "exports", name)
	if err := os.MkdirAll(host, 0o700); err != nil {
		return "", "", err
	}
	return host, stateMount + "/exports/" + name, nil
}

// ServersChanged implements Source.
func (s *LabSource) ServersChanged(ctx context.Context) ([]string, error) {
	if s.Before == nil {
		return nil, fmt.Errorf("%w: needs the servers' pre-install file listings", ErrUnavailable)
	}
	var out []string
	for _, srv := range s.Lab.Servers() {
		after, err := confkit.SnapshotServer(ctx, s.Lab.Driver, s.Lab.Remote, s.Lab.File, srv)
		if err != nil {
			return nil, err
		}
		out = append(out, confkit.DiffServer(srv, s.Before[srv], after)...)
	}
	return out, nil
}

// Wiped implements Source: the cluster no longer answers.
func (s *LabSource) Wiped(context.Context) (bool, error) {
	_, err := s.Lab.Kube()
	var ue *checks.UnreachableError
	if errors.As(err, &ue) {
		return true, nil
	}
	return false, err
}

func (s *LabSource) installState() string {
	return filepath.Join(s.Lab.StateDir(), "install-state.json")
}

// InstallStatePresent implements Source.
func (s *LabSource) InstallStatePresent() (bool, error) {
	_, err := os.Stat(s.installState())
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// Options that give the scenario an S3-compatible export store: its bucket,
// a prefix, and the name of its credentials file (endpoint, accessKeyId,
// secretAccessKey) in the lab's secrets directory.
const (
	OptionExportBucket      = "export-s3-bucket"
	OptionExportPrefix      = "export-s3-prefix"
	OptionExportCredentials = "export-s3-credentials" //nolint:gosec // an option name, not a credential
)

// ExportS3 implements Source.
func (s *LabSource) ExportS3() (S3Export, bool) {
	e := S3Export{Bucket: s.Lab.Env.Option(OptionExportBucket), Prefix: s.Lab.Env.Option(OptionExportPrefix),
		CredentialsFile: s.Lab.Env.Option(OptionExportCredentials)}
	return e, e.Bucket != "" && e.Prefix != "" && e.CredentialsFile != ""
}

// FetchExport implements Source: it downloads every object under the export
// prefix with the export store's credentials and returns the directory that
// holds MANIFEST.sha256.
func (s *LabSource) FetchExport(ctx context.Context) (string, error) {
	e, ok := s.ExportS3()
	if !ok {
		return "", errors.New("no S3-compatible export store for this run")
	}
	data, err := os.ReadFile(filepath.Join(s.Lab.ConfigDir(), "secrets", e.CredentialsFile)) //nolint:gosec // named by the runner
	if err != nil {
		return "", err
	}
	var c struct {
		Endpoint        string `json:"endpoint"`
		AccessKeyID     string `json:"accessKeyId"`
		SecretAccessKey string `json:"secretAccessKey"`
	}
	if err := yaml.Unmarshal(data, &c); err != nil {
		return "", fmt.Errorf("%s: %w", e.CredentialsFile, err)
	}
	store := &labkit.S3{Endpoint: c.Endpoint, Creds: labkit.Credentials{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey},
		HTTP: s.Lab.Env.HTTPClient()}
	keys, err := store.ListKeys(ctx, e.Bucket, e.Prefix+"/")
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp("", "officina-conf-export-")
	if err != nil {
		return "", err
	}
	root := ""
	for _, k := range keys {
		rel := strings.TrimPrefix(k, e.Prefix+"/")
		if rel == "" || strings.Contains(rel, "..") {
			continue
		}
		obj, err := store.Get(ctx, e.Bucket, k, "")
		if err != nil {
			return "", err
		}
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return "", err
		}
		if err := os.WriteFile(p, obj.Body, 0o600); err != nil {
			return "", err
		}
		if filepath.Base(p) == "MANIFEST.sha256" {
			root = filepath.Dir(p)
		}
	}
	if root == "" {
		return "", fmt.Errorf("no MANIFEST.sha256 under s3://%s/%s", e.Bucket, e.Prefix)
	}
	return root, nil
}

// RunDocumented implements Source.
func (s *LabSource) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	return s.Lab.RunDocumented(ctx, form, in)
}

// FirstPlanAt implements Source.
func (s *LabSource) FirstPlanAt(ctx context.Context) (string, error) {
	if _, err := s.Lab.Run(ctx, nil, "plan"); err != nil {
		return "", err
	}
	data, err := os.ReadFile(s.installState())
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var st struct {
		FirstPlanAt string `json:"firstPlanAt"`
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return "", err
	}
	return st.FirstPlanAt, nil
}
