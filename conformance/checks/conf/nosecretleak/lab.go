// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package nosecretleak

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// LabSource drives a lab.
type LabSource struct {
	Lab *confkit.Lab
}

// RunWithCanary runs a command with every secret file carrying the canary as
// explanatory text before its PEM block.
func (s *LabSource) RunWithCanary(ctx context.Context, canary string, args ...string) (labkit.DeployerResult, error) {
	lab, done, err := s.Lab.Variant(func(_ map[string]any, dir string) error {
		entries, err := os.ReadDir(filepath.Join(dir, "secrets"))
		if err != nil {
			return err
		}
		for _, e := range entries {
			p := filepath.Join(dir, "secrets", e.Name())
			b, err := os.ReadFile(p) //nolint:gosec // the copied secrets directory
			if err != nil {
				return err
			}
			if err := os.WriteFile(p, append([]byte(canary+"\n"), b...), 0o600); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return labkit.DeployerResult{}, err
	}
	defer done()
	return lab.Run(ctx, nil, args...)
}

func hits(data []byte, needles []string) []string {
	var out []string
	for _, n := range needles {
		if bytes.Contains(data, []byte(n)) {
			out = append(out, n)
		}
	}
	return out
}

func merge(dst map[string]bool, found []string) {
	for _, f := range found {
		dst[f] = true
	}
}

func keys(m map[string]bool) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	return out
}

// walkFiles searches every regular file below root, skipping directories by name.
func walkFiles(root string, skip map[string]bool, needles []string) ([]string, error) {
	found := map[string]bool{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			if skip[d.Name()] && p != root {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<20 {
			return nil //nolint:nilerr // unreadable or huge files are skipped
		}
		b, err := os.ReadFile(p) //nolint:gosec // searched for leaks
		if err != nil {
			return nil //nolint:nilerr // unreadable files are skipped
		}
		merge(found, hits(b, needles))
		return nil
	})
	return keys(found), err
}

// Search searches each place for the needles.
func (s *LabSource) Search(ctx context.Context, places []string, needles []string, skipHandover bool) (map[string][]string, error) {
	out := map[string][]string{}
	for _, place := range places {
		var found []string
		var err error
		switch place {
		case PlaceStateVolume:
			skip := map[string]bool{}
			if skipHandover {
				skip["handover"] = true
			}
			found, err = walkFiles(s.Lab.StateDir(), skip, needles)
		case PlaceGitTree:
			found, err = walkFiles(s.Lab.Env.RepoRoot, map[string]bool{".git": true, ".tools": true}, needles)
		case PlaceTofuState:
			found, err = s.searchTofuState(ctx, needles)
		case PlaceEvidence:
			found, err = s.searchBucket(ctx, labkit.EvidenceBucket, "records/"+s.Lab.File.Name+"/", "", needles)
		case PlaceAudit:
			found, err = s.searchBucket(ctx, labkit.AuditBucket, "audit/", time.Now().UTC().Format("/2006/01/02/"), needles)
		case PlaceServers:
			found, err = s.searchServers(ctx, needles)
		default:
			err = fmt.Errorf("unknown place %s", place)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", place, err)
		}
		out[place] = found
	}
	return out, nil
}

// searchTofuState reads the OpenTofu state Secrets, gunzipping their data.
func (s *LabSource) searchTofuState(ctx context.Context, needles []string) ([]string, error) {
	k, err := s.Lab.Kube()
	if err != nil {
		return nil, err
	}
	secs, err := k.Core.CoreV1().Secrets("officina-system").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	found := map[string]bool{}
	for _, sec := range secs.Items {
		if !strings.HasPrefix(sec.Name, "tfstate-") {
			continue
		}
		for _, v := range sec.Data {
			merge(found, hits(v, needles))
			if zr, err := gzip.NewReader(bytes.NewReader(v)); err == nil {
				if b, err := io.ReadAll(io.LimitReader(zr, 256<<20)); err == nil {
					merge(found, hits(b, needles))
				}
			}
		}
	}
	return keys(found), nil
}

// searchBucket reads every object under a prefix whose key holds filter.
func (s *LabSource) searchBucket(ctx context.Context, bucket, prefix, filter string, needles []string) ([]string, error) {
	r, err := s.Lab.Reader(ctx)
	if err != nil {
		return nil, err
	}
	ks, err := r.ListKeys(ctx, bucket, prefix)
	if err != nil {
		return nil, err
	}
	found := map[string]bool{}
	for _, k := range ks {
		if filter != "" && !strings.Contains(k, filter) {
			continue
		}
		o, err := r.Get(ctx, bucket, k, "")
		if err != nil {
			return nil, err
		}
		merge(found, hits(o.Body, needles))
	}
	return keys(found), nil
}

type inputRunner interface {
	RunInput(ctx context.Context, host string, argv []string, stdin []byte) ([]byte, error)
}

// searchServers greps every server's file systems with the needles given on
// standard input, so they never appear on a command line.
func (s *LabSource) searchServers(ctx context.Context, needles []string) ([]string, error) {
	ir, ok := s.Lab.Remote.(inputRunner)
	if !ok {
		return nil, errors.New("the lab's remote runner cannot pass standard input")
	}
	argv := []string{"sudo", "grep", "-rlsF", "-f", "/dev/stdin", "--exclude-dir=/proc", "--exclude-dir=/sys", "--exclude-dir=/dev", "--exclude-dir=/run", "/"}
	var out []string
	for _, srv := range labkit.ActiveServers(s.Lab.File) {
		files, err := ir.RunInput(ctx, srv.Address, argv, []byte(strings.Join(needles, "\n")+"\n"))
		// grep exits 1 when nothing matches.
		if err != nil && len(bytes.TrimSpace(files)) == 0 && strings.Contains(err.Error(), "status 1") {
			continue
		}
		if err != nil && len(files) == 0 {
			return nil, err
		}
		for _, f := range strings.Fields(string(files)) {
			out = append(out, srv.Name+":"+f)
		}
	}
	return out, nil
}

// HandoverSecrets returns the share and one-time password lines of the
// hand-over files.
func (s *LabSource) HandoverSecrets() ([]string, error) {
	shares, err := confkit.ReadShares(s.Lab.StateDir())
	if err != nil {
		return nil, err
	}
	out := append(append([]string{}, shares.UnsealKey...), shares.Recovery...)
	files, _ := filepath.Glob(filepath.Join(s.Lab.StateDir(), "handover", "recovery-shares-*.txt"))
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // the hand-over file
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "one-time password:"); ok && strings.TrimSpace(v) != "" {
				out = append(out, strings.TrimSpace(v))
			}
		}
	}
	return out, nil
}

// FirstAdminExists asks the secret store for the metadata of the one-time
// password entry with the deployer's role, which may read and destroy it.
func (s *LabSource) FirstAdminExists(ctx context.Context) (bool, error) {
	k, err := s.Lab.Kube()
	if err != nil {
		return false, err
	}
	jwt, err := labkit.ServiceAccountToken(ctx, k, labkit.Account{Namespace: "officina-system", Name: "officina-bootloader"}, "openbao", 10*time.Minute)
	if err != nil {
		return false, err
	}
	base := "https://openbao." + s.Lab.File.DNSZone
	client := s.Lab.Env.HTTPClient()
	body, _ := json.Marshal(map[string]string{"role": "officina-bootloader", "jwt": jwt})
	resp, err := client.Post(base+"/v1/auth/kubernetes/login", "application/json", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	var login struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	err = json.NewDecoder(resp.Body).Decode(&login)
	_ = resp.Body.Close()
	if err != nil || login.Auth.ClientToken == "" {
		return false, fmt.Errorf("secret-store login: %s", resp.Status)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/kv/metadata/officina/handover/first-admin", nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("X-Vault-Token", login.Auth.ClientToken)
	r2, err := client.Do(req)
	if err != nil {
		return false, err
	}
	_ = r2.Body.Close()
	switch r2.StatusCode {
	case http.StatusNotFound:
		return false, nil
	case http.StatusOK:
		return true, nil
	}
	return false, fmt.Errorf("first-admin metadata: %s", r2.Status)
}

// handoverMedium is where the documented move puts the hand-over file: a
// removable medium mounted on the runner's host.
var handoverMedium = "/media/officina-handover"

// RunDocumented runs a documented command in the lab's working directory.
func (s *LabSource) RunDocumented(ctx context.Context, form string, in confkit.DocsInput) (labkit.DeployerResult, error) {
	if form == FormMoveHandover {
		if fi, err := os.Stat(handoverMedium); err != nil || !fi.IsDir() {
			return labkit.DeployerResult{}, checks.Unreachable("hand-over medium", fmt.Errorf("%s is not a directory on the runner's host", handoverMedium))
		}
	}
	return s.Lab.RunDocumented(ctx, form, in)
}

// RestoreHandover moves the hand-over files back from the medium to the
// state volume.
func (s *LabSource) RestoreHandover() error {
	files, err := filepath.Glob(filepath.Join(handoverMedium, "recovery-shares-*.txt"))
	if err != nil {
		return err
	}
	dst := filepath.Join(s.Lab.StateDir(), "handover")
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	for _, f := range files {
		if err := os.Rename(f, filepath.Join(dst, filepath.Base(f))); err != nil {
			return err
		}
	}
	return nil
}
