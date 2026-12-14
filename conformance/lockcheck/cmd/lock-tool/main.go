// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Command lock-tool checks and installs the tools pinned in the component lock.
//
//	lock-tool --verify <name> [--lock <file>] -- <version command...>
//	lock-tool --install <name>... --bin <dir> [--python <interpreter>] [--cache <dir>] [--lock <file>]
//	lock-tool --chart-deps <chart dir>... [--cache <dir>] [--lock <file>]
//	lock-tool --addon-archives <dir> [--cache <dir>] [--lock <file>]
//	lock-tool --deployer-inputs <dir> [--tofu-modules <dir>] [--cache <dir>] [--lock <file>]
//
// --deployer-inputs places every input of the deployer image that is not in
// the repository (add-on and module chart archives, release manifests, the
// tools, the ansible.posix collection and an OpenTofu provider mirror), each
// verified against the lock or the modules' .terraform.lock.hcl, in the
// layout of the image's /usr/share/officina. The image build runs it.
//
// --cache names a download cache (CI restores it between runs, keyed on the
// lock). A cached file is used only when its SHA-256 matches the lock entry;
// otherwise it is downloaded again and replaced.
//
// --chart-deps places the locked archive of every dependency in a chart's
// Chart.yaml in its charts/ directory, downloaded from the repository of the
// lock entry and checked against its SHA-256. For a chart from an OCI
// repository, locked by its manifest digest, it also places the manifest in
// chart-manifests/ next to the lock. The archives and manifests are
// committed: Argo CD renders the charts from Git without reaching any chart
// repository, and ci.lockcheck checks them against the lock offline. Run it
// after a dependency changes in a Chart.yaml or the lock, and commit the
// result.
//
// --verify runs the version command and fails unless its output reports the
// version of the lock entry <name>. --install downloads each entry from its
// source, checks the SHA-256 against its digest and installs the executable in
// <dir>. A binary entry is either a plain executable or a .tar.gz, .tgz or .zip
// archive that holds the executable. A Python tool is locked with a source that
// is a requirements file in the repository (every requirement with --hash
// values); its digest is the SHA-256 of that file, and it is installed into its
// own virtual environment with pip --require-hashes.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"sigs.k8s.io/yaml"
)

const defaultLock = "charts/officina-sdv/components.lock.yaml"

// executables maps lock entry names to the name of their executable where the
// two differ.
var executables = map[string]string{
	"opentofu":    "tofu",
	"kyverno-cli": "kyverno",
}

// pythonCmd is the interpreter that creates the virtual environment of a
// Python tool (--python). The hashed requirements must resolve for its
// version: a dependency that only some Python versions need has to be in the
// requirements file with its marker.
var pythonCmd = "python3"

type entry struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Version string `json:"version"`
	Source  string `json:"source"`
	Digest  string `json:"digest"`
}

type lockFile struct {
	Components []entry `json:"components"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	var cmdArgs []string
	for i, a := range args {
		if a == "--" {
			cmdArgs = args[i+1:]
			args = args[:i]
			break
		}
	}
	fs := flag.NewFlagSet("lock-tool", flag.ContinueOnError)
	fs.SetOutput(stderr)
	verify := fs.String("verify", "", "lock entry whose version the command must report")
	install := fs.Bool("install", false, "install the named lock entries")
	bin := fs.String("bin", "", "directory that receives installed executables")
	lockPath := fs.String("lock", defaultLock, "component lock file")
	deps := fs.Bool("chart-deps", false, "place the locked archives of the named charts' dependencies in their charts/ directories")
	cache := fs.String("cache", ".tools/charts", "download cache of chart archives")
	addonArchives := fs.String("addon-archives", "", "place the locked archives of the stage-1 add-ons (<add-on>/chart.tgz, gateway-api-crds/standard-install.yaml) in this directory")
	deployer := fs.String("deployer-inputs", "", "place every lock-verified input of the deployer image in this directory (the image's /usr/share/officina layout)")
	tofuModules := fs.String("tofu-modules", "bootloader/tofu", "directory of the OpenTofu modules whose .terraform.lock.hcl name the providers to mirror")
	providerRegistry := fs.String("provider-registry", "", "base URL that replaces https://<host> of the provider registry (tests)")
	fs.StringVar(&pythonCmd, "python", "python3", "Python interpreter that creates the virtual environment of a Python tool")
	// Names and flags may come in any order (lock-tool --install helm --bin dir).
	var names []string
	for rest := args; ; {
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		names = append(names, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	switch {
	case *deployer != "" && *addonArchives == "" && !*deps && *verify == "" && !*install:
		if err := deployerInputs(*lockPath, *deployer, *cache, *tofuModules, *providerRegistry); err != nil {
			fmt.Fprintf(stderr, "lock-tool: deployer inputs: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "lock-tool: deployer inputs in %s match the lock\n", *deployer)
		return 0
	case *addonArchives != "" && !*deps && *verify == "" && !*install:
		if err := addonArchivesTo(*lockPath, *addonArchives, *cache); err != nil {
			fmt.Fprintf(stderr, "lock-tool: add-on archives: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "lock-tool: add-on archives in %s match the lock\n", *addonArchives)
		return 0
	case *deps && *verify == "" && !*install:
		if len(names) == 0 {
			fmt.Fprintln(stderr, "lock-tool: --chart-deps needs chart directories")
			return 2
		}
		status := 0
		for _, dir := range names {
			if err := chartDeps(*lockPath, dir, *cache); err != nil {
				fmt.Fprintf(stderr, "lock-tool: %s: %v\n", dir, err)
				status = 1
				continue
			}
			fmt.Fprintf(stdout, "lock-tool: dependencies of %s match the lock\n", dir)
		}
		return status
	case *verify != "" && !*install:
		if len(cmdArgs) == 0 {
			fmt.Fprintln(stderr, "lock-tool: --verify needs a version command after --")
			return 2
		}
		if err := verifyTool(*lockPath, *verify, cmdArgs); err != nil {
			fmt.Fprintf(stderr, "lock-tool: %s: %v\n", *verify, err)
			return 1
		}
		fmt.Fprintf(stdout, "lock-tool: %s matches the lock\n", *verify)
		return 0
	case *install && *verify == "":
		if *bin == "" || len(names) == 0 {
			fmt.Fprintln(stderr, "lock-tool: --install needs tool names and --bin")
			return 2
		}
		// --install caches its downloads only when --cache is given.
		installCache := ""
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "cache" {
				installCache = *cache
			}
		})
		status := 0
		for _, name := range names {
			if err := installTool(*lockPath, name, *bin, installCache); err != nil {
				fmt.Fprintf(stderr, "lock-tool: %s: %v\n", name, err)
				status = 1
				continue
			}
			fmt.Fprintf(stdout, "lock-tool: installed %s\n", name)
		}
		return status
	default:
		fmt.Fprintln(stderr, "usage: lock-tool --verify <name> [--lock <file>] -- <command...>\n"+
			"       lock-tool --install <name>... --bin <dir> [--lock <file>]\n"+
			"       lock-tool --chart-deps <chart dir>... [--cache <dir>] [--lock <file>]")
		return 2
	}
}

func findEntry(lockPath, name string) (entry, error) {
	data, err := os.ReadFile(lockPath)
	if err != nil {
		return entry{}, fmt.Errorf("component lock not readable: %w", err)
	}
	var lf lockFile
	if err := yaml.Unmarshal(data, &lf); err != nil {
		return entry{}, fmt.Errorf("component lock %s: %w", lockPath, err)
	}
	for _, e := range lf.Components {
		if e.Name == name {
			if e.Version == "" {
				return entry{}, fmt.Errorf("lock entry has no version")
			}
			return e, nil
		}
	}
	return entry{}, fmt.Errorf("not in the component lock %s", lockPath)
}

func verifyTool(lockPath, name string, cmdArgs []string) error {
	e, err := findEntry(lockPath, name)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w", strings.Join(cmdArgs, " "), err)
	}
	if !reportsVersion(string(out), e.Version) {
		return fmt.Errorf("installed version differs from the locked version %s: %s",
			e.Version, strings.TrimSpace(firstLine(ansiEscape.ReplaceAllString(string(out), ""))))
	}
	return nil
}

// ansiEscape matches terminal colour sequences that some tools print.
var ansiEscape = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

// reportsVersion reports whether output names version as a whole token,
// ignoring a leading "v" on either side.
func reportsVersion(output, version string) bool {
	output = ansiEscape.ReplaceAllString(output, "")
	v := strings.TrimPrefix(version, "v")
	re := regexp.MustCompile(`(^|[^0-9A-Za-z.])v?` + regexp.QuoteMeta(v) + `($|[^0-9A-Za-z.])`)
	return re.MatchString(output)
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}

func executableName(name string) string {
	if exe, ok := executables[name]; ok {
		return exe
	}
	return name
}

func installTool(lockPath, name, bin, cache string) error {
	e, err := findEntry(lockPath, name)
	if err != nil {
		return err
	}
	want, ok := strings.CutPrefix(e.Digest, "sha256:")
	if !ok || len(want) != 64 {
		return fmt.Errorf("lock entry has no sha256 digest")
	}
	if err := os.MkdirAll(bin, 0o750); err != nil {
		return err
	}
	if strings.HasSuffix(e.Source, ".txt") && !strings.Contains(e.Source, "://") {
		return installPython(lockPath, e, want, bin)
	}
	if e.Kind != "binary" {
		return fmt.Errorf("kind %q cannot be installed", e.Kind)
	}
	data, err := verifiedDownload(e.Source, want, cache)
	if err != nil {
		return err
	}
	exe := executableName(name)
	payload, err := extract(e.Source, data, exe)
	if err != nil {
		return err
	}
	return writeExecutable(filepath.Join(bin, exe), payload)
}

// installPython installs a Python tool from a hash-pinned requirements file
// into its own virtual environment next to bin and links its executable.
func installPython(lockPath string, e entry, want, bin string) error {
	root := filepath.Dir(filepath.Dir(filepath.Dir(lockPath))) // the lock is charts/officina-sdv/<file>
	req := filepath.Join(root, filepath.FromSlash(e.Source))
	data, err := os.ReadFile(req)
	if err != nil {
		return err
	}
	if got := sha256Hex(data); got != want {
		return fmt.Errorf("SHA-256 of %s is %s, the lock records %s", e.Source, got, want)
	}
	// Absolute, so the link in bin resolves when --bin is a relative path.
	venv, err := filepath.Abs(filepath.Join(filepath.Dir(bin), "venv-"+e.Name))
	if err != nil {
		return err
	}
	for _, args := range [][]string{
		// --clear: an environment left by another interpreter is replaced.
		{pythonCmd, "-m", "venv", venv, "--clear"},
		{filepath.Join(venv, "bin", "pip"), "install", "--require-hashes", "--no-input", "-r", req},
	} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			return fmt.Errorf("%s: %w\n%s", strings.Join(args, " "), err, out)
		}
	}
	link := filepath.Join(bin, executableName(e.Name))
	_ = os.Remove(link)
	return os.Symlink(filepath.Join(venv, "bin", executableName(e.Name)), link)
}

func download(url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<30))
}

// verifiedDownload returns the content of url whose SHA-256 must be want. With
// a cache directory, a cached copy is used only when its SHA-256 is want;
// otherwise the content is downloaded, verified and stored in the cache, so a
// stale or tampered cache entry is replaced, never used.
func verifiedDownload(url, want, cache string) ([]byte, error) {
	cached := ""
	if cache != "" {
		cached = filepath.Join(cache, want[:16]+"-"+path.Base(url))
		if data, err := os.ReadFile(cached); err == nil && sha256Hex(data) == want { //nolint:gosec // path from the lock digest
			return data, nil
		}
	}
	data, err := download(url)
	if err != nil {
		return nil, err
	}
	if got := sha256Hex(data); got != want {
		return nil, fmt.Errorf("SHA-256 of %s is %s, the lock records %s", url, got, want)
	}
	if cached != "" {
		if err := os.MkdirAll(cache, 0o750); err != nil {
			return nil, err
		}
		if err := os.WriteFile(cached, data, 0o600); err != nil {
			return nil, err
		}
	}
	return data, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// extract returns the executable from an archive, or data itself when the
// source is not an archive.
func extract(source string, data []byte, exe string) ([]byte, error) {
	base := path.Base(source)
	switch {
	case strings.HasSuffix(base, ".tar.gz"), strings.HasSuffix(base, ".tgz"):
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		tr := tar.NewReader(zr)
		for {
			h, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, err
			}
			if h.Typeflag == tar.TypeReg && path.Base(h.Name) == exe {
				return io.ReadAll(io.LimitReader(tr, 1<<30))
			}
		}
	case strings.HasSuffix(base, ".zip"):
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, err
		}
		for _, f := range zr.File {
			if path.Base(f.Name) == exe && !f.FileInfo().IsDir() {
				rc, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer func() { _ = rc.Close() }()
				return io.ReadAll(io.LimitReader(rc, 1<<30))
			}
		}
	default:
		return data, nil
	}
	return nil, fmt.Errorf("archive %s holds no executable %s", base, exe)
}

func writeExecutable(p string, data []byte) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o750); err != nil { //nolint:gosec // installed tools must be executable
		return err
	}
	return os.Rename(tmp, p)
}
