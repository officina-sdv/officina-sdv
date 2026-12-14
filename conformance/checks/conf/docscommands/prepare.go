// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package docscommands

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// OptionPrepared names the directory the preparation wrote.
const OptionPrepared = "docs-prepared"

// Prepared files and the substitution descriptions of prepared values.
const (
	FileRecord           = "record.json"
	FileReleaseKey       = "officina-release.pub"
	DescDeployerDigest   = "run deployer image digest"
	DescMirrorRepository = "run mirrored image repository"
	DescMirrorDigest     = "run mirrored image digest"
	// DescIntegratorUsername is the user name of the run's smoke integrator.
	DescIntegratorUsername = "run smoke integrator username"
)

// Missing secret inputs are named by these keys.
const (
	MissingHarborSecret = "HARBOR_CLI_SECRET" //nolint:gosec // the name of a missing input, not a credential
	MissingSTS          = "STS credentials"
	MissingArgoCD       = "ARGOCD_AUTH_TOKEN"
	MissingKeyPair      = "cosign key pair"
)

// shareDocsEnv is the run-share item that carries the prepared environment
// from the preparation to the check.
const shareDocsEnv = "docs-env"

// Checks that put the run-share items.
const (
	checkSSO       = "smoke.sso"
	checkArgoCDSSO = "conf.argocd-sso"
)

// Earlier checks the preparation reads.
const (
	checkEvidenceWorm = "smoke.evidence-worm"
	checkSignatures   = "smoke.signatures"
)

// RecordReader reads one version of an object of the evidence bucket.
type RecordReader func(ctx context.Context, key, versionID string) ([]byte, error)

// PrepareInput is what the preparation reads.
type PrepareInput struct {
	// Root is the repository checkout.
	Root string
	// Earlier are the results of the checks that ran before in this run.
	Earlier []checks.Result
	// DeployerImage is the run's deployer image by digest.
	DeployerImage string
	// ReadRecord reads the installation record; nil leaves it out.
	ReadRecord RecordReader
	// Dir receives files/ and prepared.json.
	Dir string
	// Share holds the secrets earlier checks of the run put there.
	Share *checks.Share
	// Zone is the lab's DNS zone.
	Zone string
	// AssumeRole exchanges a web identity token for auditor-read
	// credentials; nil leaves them out.
	AssumeRole func(ctx context.Context, token string) (labkit.Credentials, error)
	// KeyPair writes a cosign key pair, cosign.key and cosign.pub, into a
	// directory, encrypted with the password; nil leaves it out.
	KeyPair func(ctx context.Context, dir, password string) error
}

// Prepared is what the preparation provided, and what it could not.
type Prepared struct {
	// Files are the names of the files in files/.
	Files []string `json:"files"`
	// Values are prepared values by substitution description.
	Values map[string]string `json:"values"`
	// Missing names a file or description with the reason it is missing.
	Missing map[string]string `json:"missing"`
	// Env is the run entries' environment; it holds secrets and is never
	// written to prepared.json.
	Env []string `json:"-"`
	dir string
}

func detail(results []checks.Result, check, name string, v any) (bool, error) {
	for _, r := range results {
		if r.Name != check {
			continue
		}
		raw, ok := r.Details[name]
		if !ok {
			return false, nil
		}
		b, err := json.Marshal(raw)
		if err != nil {
			return false, err
		}
		return true, json.Unmarshal(b, v)
	}
	return false, nil
}

func ran(results []checks.Result, check string) bool {
	for _, r := range results {
		if r.Name == check {
			return true
		}
	}
	return false
}

func digestHex(ref string) string {
	_, d, ok := strings.Cut(ref, "@sha256:")
	if !ok {
		return ""
	}
	return d
}

// Prepare writes the files and values that run entries need, from the
// earlier checks of the run and from the checkout.
func Prepare(ctx context.Context, in PrepareInput) (Prepared, error) {
	p := Prepared{Values: map[string]string{}, Missing: map[string]string{}, dir: in.Dir}
	files := filepath.Join(in.Dir, "files")
	if err := os.MkdirAll(files, 0o700); err != nil {
		return p, err
	}
	put := func(name string, data []byte) error {
		if err := os.WriteFile(filepath.Join(files, name), data, 0o600); err != nil {
			return err
		}
		p.Files = append(p.Files, name)
		return nil
	}

	// The release public key committed at the repository root.
	if key, err := os.ReadFile(filepath.Join(in.Root, FileReleaseKey)); err == nil { //nolint:gosec // inside the checkout
		if err := put(FileReleaseKey, key); err != nil {
			return p, err
		}
	} else {
		p.Missing[FileReleaseKey] = "the release public key is not committed at the repository root"
	}

	// The installation record smoke.evidence-worm attacked.
	var rec struct {
		Key       string `json:"key"`
		VersionID string `json:"versionId"`
	}
	found, err := detail(in.Earlier, checkEvidenceWorm, "record", &rec)
	switch {
	case err != nil:
		p.Missing[FileRecord] = checkEvidenceWorm + " record detail: " + err.Error()
	case !ran(in.Earlier, checkEvidenceWorm):
		p.Missing[FileRecord] = checkEvidenceWorm + " did not run in this run"
	case !found || rec.Key == "":
		p.Missing[FileRecord] = checkEvidenceWorm + " named no installation record"
	case in.ReadRecord == nil:
		p.Missing[FileRecord] = "no reader of the evidence bucket"
	default:
		body, err := in.ReadRecord(ctx, rec.Key, rec.VersionID)
		if err != nil {
			p.Missing[FileRecord] = "reading " + rec.Key + ": " + err.Error()
		} else if err := put(FileRecord, body); err != nil {
			return p, err
		}
	}

	// The run's deployer image.
	if d := digestHex(in.DeployerImage); d != "" {
		p.Values[DescDeployerDigest] = d
	} else {
		p.Missing[DescDeployerDigest] = "the run has no deployer image by digest"
	}

	// The mirrored image smoke.signatures verified.
	var v struct {
		Image string `json:"image"`
	}
	found, err = detail(in.Earlier, checkSignatures, "verification", &v)
	reason := ""
	switch {
	case err != nil:
		reason = checkSignatures + " verification detail: " + err.Error()
	case !ran(in.Earlier, checkSignatures):
		reason = checkSignatures + " did not run in this run"
	case !found || v.Image == "":
		reason = checkSignatures + " verified no mirrored image"
	}
	if reason == "" {
		repoPart, _, _ := strings.Cut(v.Image, "@")
		_, repo, ok := strings.Cut(repoPart, "/officina-mirror/")
		if d := digestHex(v.Image); ok && repo != "" && d != "" {
			p.Values[DescMirrorRepository], p.Values[DescMirrorDigest] = repo, d
		} else {
			reason = checkSignatures + " verified " + v.Image + ", not a mirrored image by digest"
		}
	}
	if reason != "" {
		p.Missing[DescMirrorRepository], p.Missing[DescMirrorDigest] = reason, reason
	}

	if err := prepareSecrets(ctx, in, &p, files); err != nil {
		return p, err
	}

	sort.Strings(p.Files)
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return p, err
	}
	return p, os.WriteFile(filepath.Join(in.Dir, "prepared.json"), data, 0o600)
}

// prepareSecrets provides the run entries' secret environment from the run
// share: the registry CLI secret, auditor-read credentials, the Argo CD
// token and a throwaway cosign key pair.
func prepareSecrets(ctx context.Context, in PrepareInput, p *Prepared, files string) error {
	notPut := func(what, check string) string {
		return check + " did not put " + what + " into the run share"
	}
	if v, ok := in.Share.Get(checks.ShareHarborCLISecret); ok && len(v) > 0 {
		p.Env = append(p.Env, "HARBOR_CLI_SECRET="+string(v))
	} else {
		p.Missing[MissingHarborSecret] = notPut("the smoke integrator's registry CLI secret", checkSSO)
	}
	if v, ok := in.Share.Get(checks.ShareSmokeUsername("officina-integrator")); ok && len(v) > 0 {
		p.Values[DescIntegratorUsername] = string(v)
	} else {
		p.Missing[DescIntegratorUsername] = notPut("the smoke integrator's user name", checkSSO)
	}
	switch token, ok := in.Share.Get(checks.ShareSmokeToken("officina-auditor")); {
	case !ok || len(token) == 0:
		p.Missing[MissingSTS] = notPut("the smoke auditor's token", checkSSO)
	case in.AssumeRole == nil:
		p.Missing[MissingSTS] = "no STS client for auditor-read"
	default:
		c, err := in.AssumeRole(ctx, string(token))
		if err != nil {
			p.Missing[MissingSTS] = "assume-role-with-web-identity for auditor-read: " + err.Error()
			break
		}
		p.Env = append(p.Env, "AWS_ACCESS_KEY_ID="+c.AccessKeyID, "AWS_SECRET_ACCESS_KEY="+c.SecretAccessKey, "AWS_SESSION_TOKEN="+c.SessionToken)
	}
	if v, ok := in.Share.Get(checks.ShareArgoCDToken); ok && len(v) > 0 {
		p.Env = append(p.Env, "ARGOCD_AUTH_TOKEN="+string(v), "ARGOCD_SERVER=argocd."+in.Zone, "ARGOCD_OPTS=--grpc-web")
	} else {
		p.Missing[MissingArgoCD] = notPut("the smoke viewer's Argo CD token", checkArgoCDSSO)
	}
	if in.KeyPair == nil {
		p.Missing[MissingKeyPair] = "no key pair generator"
		return nil
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	password := base64.RawURLEncoding.EncodeToString(b)
	if err := in.KeyPair(ctx, files, password); err != nil {
		p.Missing[MissingKeyPair] = err.Error()
		return nil
	}
	for _, name := range []string{"cosign.key", "cosign.pub"} {
		if _, err := os.Stat(filepath.Join(files, name)); err != nil {
			p.Missing[MissingKeyPair] = "the key pair generator wrote no " + name
			return nil
		}
		p.Files = append(p.Files, name)
	}
	p.Env = append(p.Env, "COSIGN_PASSWORD="+password)
	return nil
}

// cosignKeyPair makes a throwaway key pair with the locked cosign.
func cosignKeyPair(ctx context.Context, dir, password string) error {
	cmd := exec.CommandContext(ctx, "cosign", "generate-key-pair")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "COSIGN_PASSWORD="+password)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("cosign generate-key-pair: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// LoadPrepared reads what a preparation wrote.
func LoadPrepared(dir string) (Prepared, error) {
	data, err := os.ReadFile(filepath.Join(dir, "prepared.json")) //nolint:gosec // written by the preparation
	if err != nil {
		return Prepared{}, err
	}
	var p Prepared
	if err := json.Unmarshal(data, &p); err != nil {
		return Prepared{}, fmt.Errorf("prepared.json: %w", err)
	}
	if p.Values == nil {
		p.Values = map[string]string{}
	}
	if p.Missing == nil {
		p.Missing = map[string]string{}
	}
	p.dir = dir
	return p, nil
}

// copyFiles copies the prepared files into a working directory.
func (p Prepared) copyFiles(dir string) error {
	for _, name := range p.Files {
		data, err := os.ReadFile(filepath.Join(p.dir, "files", name)) //nolint:gosec // written by the preparation
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// preparation is the runner's preparation of conf.docs-commands: it reads
// the installation record through export-reader.
func preparation(ctx context.Context, env *checks.Env) (map[string]string, func(), error) {
	dir, err := os.MkdirTemp("", "officina-docs-prepared-")
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	read := func(ctx context.Context, key, version string) ([]byte, error) {
		k, err := labkit.NewKube(env)
		if err != nil {
			return nil, err
		}
		s3, err := labkit.RoleS3(ctx, env, k, "export-reader", time.Hour)
		if err != nil {
			return nil, err
		}
		obj, err := s3.Get(ctx, labkit.EvidenceBucket, key, version)
		if err != nil {
			return nil, err
		}
		if len(obj.Body) == 0 {
			return nil, errors.New("empty object")
		}
		return obj.Body, nil
	}
	assume := func(ctx context.Context, token string) (labkit.Credentials, error) {
		return labkit.AssumeRoleWithWebIdentity(ctx, env.HTTPClient(), labkit.S3Endpoint(env), "auditor-read", token, time.Hour)
	}
	p, err := Prepare(ctx, PrepareInput{Root: env.RepoRoot, Earlier: env.EarlierResults(),
		DeployerImage: env.Option(labkit.OptionDeployerImage), ReadRecord: read, Dir: dir,
		Share: env.Share, Zone: env.Lab.DNSZone, AssumeRole: assume, KeyPair: cosignKeyPair})
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	b, err := json.Marshal(p.Env)
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	env.Share.Put(shareDocsEnv, b)
	return map[string]string{OptionPrepared: dir}, cleanup, nil
}

func init() { checks.RegisterPreparation(Name, preparation) }
