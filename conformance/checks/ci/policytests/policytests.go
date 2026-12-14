// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package policytests

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	yamlv3 "go.yaml.in/yaml/v3"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/testdata/policy"
)

// Name is the public name of the check.
const Name = "ci.policy-tests"

// Locations relative to the repository root.
const (
	// SpecDir holds the Kyverno CLI test specs (kyverno-test.yaml).
	SpecDir = "charts/platform/admission/tests"
	// FixtureDir holds the policy fixtures (pods/, rbac/, namespaces/).
	FixtureDir = "conformance/testdata/policy"
	// AdmissionChart is the chart whose policies are tested.
	AdmissionChart = "charts/platform/admission"
	lockFile       = "charts/officina-sdv/components.lock.yaml"
	// placeholderHost is the registry host of the fixtures.
	placeholderHost = "registry.officina.test"
	registryImage   = "oci-registry"
)

// offlineSigningConfig makes cosign sign with a key only: no transparency
// log, no timestamp authority, no certificate authority, so it contacts no
// public Sigstore service.
const offlineSigningConfig = `{
  "mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json",
  "caUrls": [],
  "oidcUrls": [],
  "rekorTlogUrls": [],
  "tsaUrls": [],
  "rekorTlogConfig": {"selector": "ANY"},
  "tsaConfig": {"selector": "ANY"}
}
`

// Options configures a run.
type Options struct {
	RepoRoot string
	// Env is added to the environment of every tool (for example proxies).
	Env []string
	// AddonManifests is the rendered stage-1 add-on manifests (make
	// policy-tests renders them from the locked archives with
	// bootloader/cmd/addon-render); default <RepoRoot>/.tools/addons/rendered.yaml.
	AddonManifests string
}

// Result is one expected result of a test spec and what Kyverno reported.
type Result struct {
	Spec     string
	Policy   string
	Kind     string
	Resource string
	Want     string
	Got      string
}

// Output is the outcome of a run.
type Output struct {
	Results       []Result
	Rendered      []byte
	PublicKey     []byte
	AddonFindings []string
	// Raw is the Kyverno CLI output of every spec, for diagnosis.
	Raw []byte
}

type image struct {
	Ref    string `yaml:"ref"`
	Signed bool   `yaml:"signed"`
}

func (o Options) env() []string {
	return append(os.Environ(), o.Env...)
}

func (o Options) command(ctx context.Context, bin string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // fixed tools of the check
	cmd.Env = o.env()
	return cmd
}

// containerTool returns docker or podman.
func containerTool() (string, error) {
	for _, t := range []string{"docker", "podman"} {
		if p, err := exec.LookPath(t); err == nil {
			return p, nil
		}
	}
	return "", errors.New("neither docker nor podman is on PATH")
}

// lockedImage returns the source and digest of an image entry of the lock.
func lockedImage(root, entry string) (string, string, error) {
	data, err := os.ReadFile(filepath.Join(root, lockFile)) //nolint:gosec // repository file
	if err != nil {
		return "", "", err
	}
	var lf struct {
		Components []struct {
			Name   string `yaml:"name"`
			Kind   string `yaml:"kind"`
			Source string `yaml:"source"`
			Digest string `yaml:"digest"`
		} `yaml:"components"`
	}
	if err := yamlv3.Unmarshal(data, &lf); err != nil {
		return "", "", err
	}
	for _, c := range lf.Components {
		if c.Name == entry && c.Kind == "image" && c.Digest != "" {
			return c.Source, c.Digest, nil
		}
	}
	return "", "", fmt.Errorf("lock entry %s missing", entry)
}

// startRegistry runs the locked OCI registry image on a free local port and
// returns its host and a stop function.
func startRegistry(ctx context.Context, o Options, root string) (string, func(), error) {
	source, digest, err := lockedImage(root, registryImage)
	if err != nil {
		return "", nil, err
	}
	tool, err := containerTool()
	if err != nil {
		return "", nil, err
	}
	out, err := o.command(ctx, tool, "run", "-d", "--rm", "-p", "127.0.0.1::5000", source+"@"+digest).Output()
	if err != nil {
		return "", nil, fmt.Errorf("start the registry: %w", exitDetail(err))
	}
	id := strings.TrimSpace(string(out))
	stop := func() { _ = exec.Command(tool, "rm", "-f", id).Run() } //nolint:gosec // container id from the tool
	port, err := o.command(ctx, tool, "port", id, "5000/tcp").Output()
	if err != nil {
		stop()
		return "", nil, fmt.Errorf("registry port: %w", exitDetail(err))
	}
	host := strings.TrimSpace(strings.SplitN(string(port), "\n", 2)[0])
	host = strings.Replace(host, "0.0.0.0", "127.0.0.1", 1)
	deadline := time.Now().Add(time.Minute)
	for {
		resp, err := http.Get("http://" + host + "/v2/") //nolint:gosec,noctx // local registry
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return host, stop, nil
			}
		}
		if time.Now().After(deadline) {
			stop()
			return "", nil, fmt.Errorf("the registry on %s did not start", host)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func exitDetail(err error) error {
	var ee *exec.ExitError
	if errors.As(err, &ee) && len(ee.Stderr) > 0 {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(ee.Stderr)))
	}
	return err
}

// pushImages pushes a small image under each fixture repository, signs the
// signed ones, and returns the replacement of every placeholder reference.
func pushImages(ctx context.Context, o Options, root, host, cosignKey, signingConfig string) (map[string]string, error) {
	data, err := os.ReadFile(filepath.Join(root, FixtureDir, "images.yaml")) //nolint:gosec // repository file
	if err != nil {
		return nil, err
	}
	var doc struct {
		Images []image `yaml:"images"`
	}
	if err := yamlv3.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	repl := map[string]string{}
	for _, im := range doc.Images {
		rest, ok := strings.CutPrefix(im.Ref, placeholderHost+"/")
		if !ok {
			return nil, fmt.Errorf("image %s is not on %s", im.Ref, placeholderHost)
		}
		repo, tag := rest, "latest"
		if i := strings.Index(rest, "@"); i >= 0 {
			repo = rest[:i]
		} else if i := strings.LastIndex(rest, ":"); i >= 0 {
			repo, tag = rest[:i], rest[i+1:]
		}
		img, err := random.Image(512, 1)
		if err != nil {
			return nil, err
		}
		ref, err := name.NewTag(host+"/"+repo+":"+tag, name.Insecure)
		if err != nil {
			return nil, err
		}
		if err := remote.Write(ref, img, remote.WithContext(ctx)); err != nil {
			return nil, fmt.Errorf("push %s: %w", ref, err)
		}
		d, err := img.Digest()
		if err != nil {
			return nil, err
		}
		byDigest := host + "/" + repo + "@" + d.String()
		if strings.Contains(rest, "@") {
			repl[im.Ref] = byDigest
		} else {
			repl[im.Ref] = host + "/" + rest
		}
		if im.Signed {
			cmd := o.command(ctx, "cosign", "sign", "--yes", "--key", cosignKey,
				"--signing-config", signingConfig, "--allow-http-registry", byDigest)
			cmd.Env = append(cmd.Env, "COSIGN_PASSWORD=")
			if out, err := cmd.CombinedOutput(); err != nil {
				return nil, fmt.Errorf("cosign sign %s: %w: %s", byDigest, err, strings.TrimSpace(string(out)))
			}
		}
	}
	return repl, nil
}

// replaceAll applies the replacements, longest placeholder first, then maps
// the remaining placeholder host to the local registry.
func replaceAll(s string, repl map[string]string, host string) string {
	keys := make([]string, 0, len(repl))
	for k := range repl {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	for _, k := range keys {
		s = strings.ReplaceAll(s, k, repl[k])
	}
	return strings.ReplaceAll(s, placeholderHost, host)
}

// buildWorkDir copies the test specs and the rewritten fixtures into dir.
func buildWorkDir(root, dir string, repl map[string]string, host string) error {
	specs := filepath.Join(root, SpecDir)
	err := filepath.WalkDir(specs, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(specs, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dir, rel), 0o750)
		}
		data, err := os.ReadFile(p) //nolint:gosec // repository file
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, rel), data, 0o600)
	})
	if err != nil {
		return err
	}
	for _, sub := range []string{"pods", "rbac", "namespaces"} {
		src := filepath.Join(root, FixtureDir, sub)
		dst := filepath.Join(dir, "resources", sub)
		if err := os.MkdirAll(dst, 0o750); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range entries {
			data, err := os.ReadFile(filepath.Join(src, e.Name())) //nolint:gosec // repository file
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(dst, e.Name()), []byte(replaceAll(string(data), repl, host)), 0o600); err != nil {
				return err
			}
		}
	}
	return nil
}

// render renders the admission policies with the throwaway public key and
// the test exception list.
func render(ctx context.Context, o Options, root, work, publicKey string, repl map[string]string, host string) ([]byte, error) {
	exc, err := os.ReadFile(filepath.Join(root, FixtureDir, "bootstrap-exceptions.yaml")) //nolint:gosec // repository file
	if err != nil {
		return nil, err
	}
	var exceptions map[string]any
	if err := yamlv3.Unmarshal([]byte(replaceAll(string(exc), repl, host)), &exceptions); err != nil {
		return nil, err
	}
	values, err := yamlv3.Marshal(map[string]any{
		"platform":            map[string]any{"signingPublicKey": publicKey, "mirror": host + "/officina-mirror"},
		"bootstrapExceptions": exceptions,
	})
	if err != nil {
		return nil, err
	}
	vf := filepath.Join(work, "values.yaml")
	if err := os.WriteFile(vf, values, 0o600); err != nil {
		return nil, err
	}
	out, err := o.command(ctx, "helm", "template", "officina-admission", filepath.Join(root, AdmissionChart),
		"--namespace", "kyverno", "--show-only", "templates/policies.yaml", "-f", vf).Output()
	if err != nil {
		return nil, fmt.Errorf("render the admission chart: %w", exitDetail(err))
	}
	return out, nil
}

// kyvernoBinary returns the Kyverno CLI: on PATH, else in .tools/bin.
func kyvernoBinary(root string) (string, error) {
	if p, err := exec.LookPath("kyverno"); err == nil {
		return p, nil
	}
	p := filepath.Join(root, ".tools", "bin", "kyverno")
	if _, err := os.Stat(p); err == nil {
		return p, nil
	}
	return "", errors.New("kyverno is not on PATH; install it from the component lock")
}

// Run renders the admission policies, signs the signed fixtures in the
// locked local OCI registry and runs the Kyverno CLI on every test spec.
func Run(ctx context.Context, o Options) (Output, error) {
	var out Output
	root, err := filepath.Abs(o.RepoRoot)
	if err != nil {
		return out, err
	}
	kyverno, err := kyvernoBinary(root)
	if err != nil {
		return out, err
	}
	work, err := os.MkdirTemp("", "officina-policy-tests-")
	if err != nil {
		return out, err
	}
	defer func() { _ = os.RemoveAll(work) }()
	// cosign and kyverno keep their caches in the work directory.
	o.Env = append(o.Env, "HOME="+work, "DOCKER_CONFIG="+filepath.Join(work, "docker"))

	kp, err := policy.GenerateKeyPair(work)
	if err != nil {
		return out, err
	}
	cosignKey, err := policy.CosignKey(kp, "cosign")
	if err != nil {
		return out, err
	}
	if out.PublicKey, err = os.ReadFile(kp.PublicKey); err != nil {
		return out, err
	}
	signingConfig := filepath.Join(work, "signing-config.json")
	if err := os.WriteFile(signingConfig, []byte(offlineSigningConfig), 0o600); err != nil {
		return out, err
	}

	host, stop, err := startRegistry(ctx, o, root)
	if err != nil {
		return out, err
	}
	defer stop()
	repl, err := pushImages(ctx, o, root, host, cosignKey, signingConfig)
	if err != nil {
		return out, err
	}
	tests := filepath.Join(work, "tests")
	if err := buildWorkDir(root, tests, repl, host); err != nil {
		return out, err
	}
	if out.Rendered, err = render(ctx, o, root, work, string(out.PublicKey), repl, host); err != nil {
		return out, err
	}
	if err := os.WriteFile(filepath.Join(tests, "policies.yaml"), out.Rendered, 0o600); err != nil {
		return out, err
	}
	results, raw, err := runKyverno(ctx, o, kyverno, tests)
	out.Raw = raw
	if err != nil {
		return out, err
	}
	out.Results = results
	out.AddonFindings = addonFindings(o, root)
	return out, nil
}

func init() {
	checks.Register(checks.Check{
		Name:  Name,
		Suite: checks.SuiteOffline,
		Run: func(ctx context.Context, env *checks.Env) (checks.Report, error) {
			out, err := Run(ctx, Options{RepoRoot: env.RepoRoot})
			if err != nil {
				return checks.Report{}, err
			}
			var findings []string
			for _, r := range out.Results {
				if r.Got != r.Want {
					findings = append(findings, fmt.Sprintf("%s: %s on %s %s: got %s, want %s", r.Spec, r.Policy, r.Kind, r.Resource, r.Got, r.Want))
				}
			}
			findings = append(findings, out.AddonFindings...)
			details := map[string]any{"results": len(out.Results)}
			if len(findings) > 0 {
				return checks.Report{Verdict: checks.Fail, Details: details, Observations: findings}, nil
			}
			return checks.Report{Verdict: checks.Pass, Details: details}, nil
		},
	})
}
