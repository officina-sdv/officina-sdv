// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/oklog/ulid/v2"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/profiles"
	"github.com/officina-sdv/officina-sdv/conformance/checks"
	_ "github.com/officina-sdv/officina-sdv/conformance/checks/all" // registers every check
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke"
	"github.com/officina-sdv/officina-sdv/conformance/checks/smoke/gitops"
	"github.com/officina-sdv/officina-sdv/conformance/lab/driver"
	"github.com/officina-sdv/officina-sdv/conformance/lab/kindlab"
)

const usage = `usage:
  lab run [--lab <file> | --local] [--suite smoke|conformance|offline|<check>]... [<check>...]
          [--deployer-image <repository>@sha256:<digest>]
          [--expect-red] [--tests <file>...] [--artefact <file>]... [--option <name>=<value>]... [--state <dir>]
          [--s3-endpoint <url>] [--web-identity-token-file <file>]
  lab upload-pending [--lab <file>] [--state <dir>] [--s3-endpoint <url>] [--web-identity-token-file <file>]
  lab check <check>... [--result <file>] [--range <git range>] [--build-only] [--include-untracked] [--repo <dir>]
  lab docs-sequence <install run record> <record>...
  lab kind create|unseal-key|git-server|delete --lab <kind lab file>
`

const (
	exitPass    = 0
	exitFail    = 1
	exitRefused = 2

	evidenceBucket     = "officina-evidence"
	writerRole         = "conformance-writer"
	tokenFileEnv       = "OFFICINA_CONFORMANCE_TOKEN_FILE"
	defaultRetainDays  = 1095
	labelRevision      = "org.opencontainers.image.revision"
	labelBinarySHA256  = "io.github.officina-sdv.bootloader.binary-sha256"
	componentsLockPath = "charts/officina-sdv/components.lock.yaml"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	a := &app{
		stdout:     os.Stdout,
		stderr:     os.Stderr,
		registry:   checks.Default,
		buildInfo:  debug.ReadBuildInfo,
		executable: os.Executable,
		getenv:     os.Getenv,
	}
	code := a.Main(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

// app is the runner with its dependencies, so that tests can replace them.
type app struct {
	stdout, stderr io.Writer
	registry       *checks.Registry
	// repoRoot is the checkout to use; empty means the git top level of the
	// working directory.
	repoRoot   string
	buildInfo  func() (*debug.BuildInfo, bool)
	executable func() (string, error)
	getenv     func(string) string
	// cleaner builds the run hygiene's cleaner; labCleaner when nil.
	cleaner func(ctx context.Context, env *checks.Env) (smoke.Cleaner, error)
	// profilesDir holds the profile files; <checkout>/charts/officina-sdv/profiles
	// when empty.
	profilesDir string
	// recordedProfile reads the profile and target the lab was installed
	// with (ConfigMap officina-gateway/lab-profile); ok is false without
	// the record. Read through kubeClient when nil.
	recordedProfile func(ctx context.Context, env *checks.Env) (profile, target string, ok bool, err error)
	// kubeClient builds a Kubernetes client from a kubeconfig.
	kubeClient func(kubeconfig string) (kubernetes.Interface, error)
}

// Main runs one command and returns the exit status.
func (a *app) Main(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.stderr, usage)
		return exitRefused
	}
	switch args[0] {
	case "run":
		return a.run(ctx, args[1:])
	case "upload-pending":
		return a.uploadPending(ctx, args[1:])
	case "check":
		return a.check(ctx, args[1:])
	case "docs-sequence":
		return a.docsSequence(args[1:])
	case "kind":
		return a.kind(ctx, args[1:])
	case "help", "-h", "--help":
		fmt.Fprint(a.stdout, usage)
		return exitPass
	}
	fmt.Fprintf(a.stderr, "unknown command %q\n%s", args[0], usage)
	return exitRefused
}

func (a *app) refuse(format string, args ...any) int {
	fmt.Fprintf(a.stderr, "refused: "+format+"\n", args...)
	return exitRefused
}

// options are the parsed command-line options of every command.
type options struct {
	names            []string
	lab              string
	suites           []string
	deployerImage    string
	expectRed        bool
	tests            []string
	artefacts        []string
	checkOptions     []string
	local            bool
	state            string
	result           string
	gitRange         string
	buildOnly        bool
	includeUntracked bool
	repo             string
	s3Endpoint       string
	tokenFile        string
}

func parseOptions(args []string, allowed map[string]bool) (*options, error) {
	o := &options{}
	values := map[string]*string{
		"--lab": &o.lab, "--deployer-image": &o.deployerImage,
		"--state": &o.state, "--result": &o.result, "--range": &o.gitRange, "--repo": &o.repo,
		"--s3-endpoint": &o.s3Endpoint, "--web-identity-token-file": &o.tokenFile,
	}
	lists := map[string]*[]string{"--suite": &o.suites, "--artefact": &o.artefacts, "--option": &o.checkOptions}
	bools := map[string]*bool{"--expect-red": &o.expectRed, "--local": &o.local, "--build-only": &o.buildOnly, "--include-untracked": &o.includeUntracked}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "--") {
			o.names = append(o.names, arg)
			continue
		}
		flag, val, hasVal := strings.Cut(arg, "=")
		if !allowed[flag] {
			return nil, fmt.Errorf("unknown option %s", flag)
		}
		next := func() (string, error) {
			if hasVal {
				return val, nil
			}
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
				return "", fmt.Errorf("%s needs a value", flag)
			}
			i++
			return args[i], nil
		}
		switch {
		case flag == "--tests":
			if hasVal {
				o.tests = append(o.tests, val)
			}
			for i+1 < len(args) && strings.HasSuffix(args[i+1], "_test.go") && !strings.HasPrefix(args[i+1], "--") {
				i++
				o.tests = append(o.tests, args[i])
			}
			if len(o.tests) == 0 {
				return nil, errors.New("--tests needs at least one _test.go file")
			}
		case values[flag] != nil:
			v, err := next()
			if err != nil {
				return nil, err
			}
			*values[flag] = v
		case lists[flag] != nil:
			v, err := next()
			if err != nil {
				return nil, err
			}
			*lists[flag] = append(*lists[flag], v)
		case bools[flag] != nil:
			if hasVal {
				return nil, fmt.Errorf("%s takes no value", flag)
			}
			*bools[flag] = true
		}
	}
	return o, nil
}

func flagSet(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

func defaultStateDir(getenv func(string) string) string {
	return filepath.Join(getenv("HOME"), ".local", "state", "officina-conformance")
}

func newRunID() string {
	return ulid.MustNew(ulid.Timestamp(time.Now()), rand.Reader).String()
}

func (a *app) repo(override string) (string, error) {
	if override != "" {
		return override, nil
	}
	if a.repoRoot != "" {
		return a.repoRoot, nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return git(wd, "rev-parse", "--show-toplevel")
}

// selectChecks resolves suites and check names to registered checks.
func (a *app) selectChecks(suites, names []string) ([]checks.Check, error) {
	seen := map[string]bool{}
	var out []checks.Check
	add := func(c checks.Check) {
		if !seen[c.Name] {
			seen[c.Name] = true
			out = append(out, c)
		}
	}
	for _, s := range suites {
		switch checks.Suite(s) {
		case checks.SuiteSmoke, checks.SuiteConformance, checks.SuiteOffline:
			for _, c := range a.registry.BySuite(checks.Suite(s)) {
				add(c)
			}
		default:
			names = append(names, s)
		}
	}
	for _, n := range names {
		c, ok := a.registry.Lookup(n)
		if !ok {
			return nil, fmt.Errorf("unknown check %q", n)
		}
		add(c)
	}
	if len(out) == 0 {
		return nil, errors.New("no check selected")
	}
	// The documented-commands check confirms other checks of the same run,
	// so it runs after all of them.
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name != lastCheck && out[j].Name == lastCheck })
	return out, nil
}

// lastCheck runs after every other selected check.
const lastCheck = "conf.docs-commands"

// labConfig is the part of the deployer's lab configuration the runner reads.
type labConfig struct {
	// Profile is the lab's profile; minimum when absent.
	Profile string `json:"profile"`
	Git     struct {
		Revision string `json:"revision"`
	} `json:"git"`
	Evidence struct {
		RetentionDays int `json:"retentionDays"`
	} `json:"evidence"`
}

func readLabConfig(path string) (*labConfig, error) {
	var c labConfig
	if path == "" {
		return &c, nil
	}
	data, err := os.ReadFile(path) //nolint:gosec // named by the lab file
	if err != nil {
		return nil, fmt.Errorf("lab configuration: %w", err)
	}
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("lab configuration %s: %w", path, err)
	}
	return &c, nil
}

// deployer is the verified deployer image of a lab run.
type deployer struct {
	digest   string
	revision string
}

// resolveDeployer looks up the deployer image by digest in the lab registry
// and checks that it carries the deployer's labels.
func resolveDeployer(ctx context.Context, registryHost, ref string) (*deployer, error) {
	d, err := name.NewDigest(ref)
	if err != nil {
		return nil, fmt.Errorf("--deployer-image %q is not a <repository>@sha256:<digest> reference: %w", ref, err)
	}
	target := d.Context().RepositoryStr() + "@" + d.DigestStr()
	if registryHost != "" {
		target = registryHost + "/" + target
	} else {
		target = d.String()
	}
	td, err := name.NewDigest(target)
	if err != nil {
		return nil, err
	}
	img, err := remote.Image(td, remote.WithContext(ctx))
	if err != nil {
		return nil, fmt.Errorf("deployer image %s: %w", td, err)
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		return nil, fmt.Errorf("deployer image %s: %w", td, err)
	}
	labels := cfg.Config.Labels
	rev, sum := labels[labelRevision], labels[labelBinarySHA256]
	if len(rev) != 40 {
		return nil, fmt.Errorf("deployer image %s: label %s missing or not a commit", td, labelRevision)
	}
	if len(sum) != 64 {
		return nil, fmt.Errorf("deployer image %s: label %s missing", td, labelBinarySHA256)
	}
	return &deployer{digest: d.DigestStr(), revision: rev}, nil
}

func (a *app) operator() Operator {
	u := a.getenv("USER")
	if u == "" {
		u = "unknown"
	}
	return Operator{Username: u, Verified: false, OSUser: u}
}

// store builds the record store; S3 is configured only when a lab and a web
// identity token are available.
func (a *app) store(o *options, lab *driver.LabFile, retentionDays int) (*Store, string) {
	state := o.state
	if state == "" {
		state = defaultStateDir(a.getenv)
	}
	if retentionDays <= 0 {
		retentionDays = defaultRetainDays
	}
	s := &Store{StateDir: state, Bucket: evidenceBucket, Retention: time.Duration(retentionDays) * 24 * time.Hour}
	endpoint := o.s3Endpoint
	if endpoint == "" && lab != nil {
		endpoint = "https://s3." + lab.DNSZone
	}
	token := o.tokenFile
	if token == "" {
		token = a.getenv(tokenFileEnv)
	}
	switch {
	case endpoint == "":
		return s, "no lab: the record stays pending"
	case token == "":
		return s, "no web identity token for " + writerRole + " (--web-identity-token-file or " + tokenFileEnv + "): the record stays pending"
	}
	s.S3 = &S3Client{Endpoint: endpoint, Creds: &WebIdentitySTS{Endpoint: endpoint, Role: writerRole, TokenFile: token, Duration: maxSTSDuration}}
	return s, ""
}

func (a *app) run(ctx context.Context, args []string) int {
	o, err := parseOptions(args, flagSet("--lab", "--suite", "--deployer-image", "--expect-red", "--tests",
		"--artefact", "--option", "--local", "--state", "--s3-endpoint", "--web-identity-token-file"))
	if err != nil {
		return a.refuse("%v", err)
	}
	checkOpts, err := parseCheckOptions(o.checkOptions)
	if err != nil {
		return a.refuse("%v", err)
	}
	if len(o.tests) > 0 && !o.expectRed {
		return a.refuse("--tests is only accepted with --expect-red")
	}
	if o.local == (o.lab != "") {
		return a.refuse("give exactly one of --lab <file> and --local")
	}
	selected, err := a.selectChecks(o.suites, o.names)
	if err != nil {
		return a.refuse("%v", err)
	}
	var lab *driver.LabFile
	var kindLab *kindlab.Lab
	cfg := &labConfig{}
	if o.lab != "" {
		if lab, kindLab, err = loadLabFile(o.lab); err != nil {
			return a.refuse("lab file: %v", err)
		}
		if cfg, err = readLabConfig(lab.Config); err != nil {
			return a.refuse("%v", err)
		}
	}
	profile, target := cfg.Profile, ""
	if profile == "" {
		profile = profiles.Default
	}
	var notApplicable []checks.NotApplicableEntry
	var profileParts []checks.NotApplicableEntry
	if lab != nil {
		target = lab.Target
		repo, err := a.repo("")
		if err != nil {
			return a.refuse("%v", err)
		}
		if selected, notApplicable, profileParts, err = a.applicable(repo, selected, explicitNames(o), profile, target); err != nil {
			return a.refuse("%v", err)
		}
		if len(selected) == 0 {
			return a.refuse("no selected check applies to profile %s on target %s", profile, target)
		}
	}
	needsLab, hasOffline, hasUnit := false, false, false
	for _, c := range selected {
		needsLab = needsLab || c.Suite != checks.SuiteOffline
		hasOffline = hasOffline || c.Suite == checks.SuiteOffline
		hasUnit = hasUnit || c.Name == "ci.unit"
	}
	if len(o.tests) > 0 && !hasUnit {
		return a.refuse("--tests needs the check ci.unit")
	}
	if needsLab && o.local {
		return a.refuse("smoke and conformance checks need --lab")
	}
	if needsLab && o.deployerImage == "" {
		return a.refuse("--deployer-image <repository>@sha256:<digest> is required with smoke or conformance checks")
	}

	if lab != nil && needsLab {
		state := o.state
		if state == "" {
			state = defaultStateDir(a.getenv)
		}
		unlock, err := lockLab(state, lab.Name)
		if err != nil {
			return a.refuse("%v", err)
		}
		defer unlock()
	}
	selected = scheduleExclusive(selected)

	repo, err := a.repo("")
	if err != nil {
		return a.refuse("%v", err)
	}
	bi, _ := a.buildInfo()
	if err := checkClean(repo, bi); err != nil {
		return a.refuse("%v", err)
	}
	exe, err := a.executable()
	if err != nil {
		return a.refuse("runner binary: %v", err)
	}
	binary, err := binaryFromBuildInfo(bi, exe)
	if err != nil {
		return a.refuse("%v", err)
	}
	head := binary.VCSRevision

	var dep *deployer
	if o.deployerImage != "" {
		if dep, err = resolveDeployer(ctx, lab.Registry, o.deployerImage); err != nil {
			return a.refuse("%v", err)
		}
	}
	revision := head
	if lab != nil {
		revision = cfg.Git.Revision
		if revision == "" && dep != nil {
			revision = dep.revision
		}
		if revision == "" {
			return a.refuse("the lab's git revision is unknown: set git.revision in %s or give --deployer-image", lab.Config)
		}
		if hasOffline && revision != head {
			return a.refuse("the offline checks run at the lab's revision %s, but the checkout is at %s", revision, head)
		}
	}

	runID := newRunID()
	env := &checks.Env{RunID: runID, RepoRoot: repo, Options: map[string]string{}, Share: checks.NewShare()}
	if o.expectRed {
		env.Options["expect-red"] = "true"
	}
	if len(o.tests) > 0 {
		env.Options["tests"] = strings.Join(o.tests, "\n")
	}
	rec := &Record{
		APIVersion:  recordAPIVersion,
		Kind:        recordKind,
		RunID:       runID,
		Mode:        ModeVerify,
		GitRevision: revision,
		Runner: RunnerInfo{Binary: binary, Operator: a.operator(),
			ToolVersions: map[string]string{"go": bi.GoVersion}},
	}
	if o.expectRed {
		rec.Mode = ModeExpectRed
	}
	if lab != nil {
		rec.LabName, rec.LabProfile, rec.LabTarget, rec.NotApplicable = lab.Name, profile, target, notApplicable
		env.Lab = checks.Lab{Name: lab.Name, DNSZone: lab.DNSZone, ConfigPath: lab.Config, Profile: profile, Target: target,
			NotApplicable: profileParts}
		setLabEnv(env, o, lab, revision, a.getenv)
		if needsLab && kindLab != nil {
			kc, cleanup, err := a.kindCredential(ctx, kindLab, runID)
			if err != nil {
				return a.refuse("the run's certificate from the existing cluster: %v", err)
			}
			defer cleanup()
			env.Kube.Kubeconfig = kc
		}
		if needsLab {
			if err := a.checkRecordedProfile(ctx, env, profile, target); err != nil {
				return a.refuse("%v", err)
			}
		}
	}
	for k, v := range checkOpts {
		env.Options[k] = v
	}
	if dep != nil {
		rec.DeployerDigest = dep.digest
	}
	if data, err := os.ReadFile(filepath.Join(repo, componentsLockPath)); err == nil { //nolint:gosec // inside the checkout
		rec.ComponentsLockDigest = "sha256:" + sha256Hex(data)
	}

	rec.StartedAt = time.Now().UTC()
	bySuite := map[checks.Suite][]checks.Result{}
	var done []checks.Result
	env.Earlier = func() []checks.Result { return append([]checks.Result(nil), done...) }
	for _, c := range selected {
		r := a.execute(ctx, c, env)
		done = append(done, r)
		bySuite[c.Suite] = append(bySuite[c.Suite], r)
		fmt.Fprintf(a.stdout, "%-5s %s\n", r.Verdict, r.Name)
		for _, obs := range r.Observations {
			fmt.Fprintf(a.stdout, "      %s\n", obs)
		}
	}
	hygieneOK := true
	if needsLab && lab != nil {
		hygieneOK = a.hygiene(ctx, env)
	}
	rec.EndedAt = time.Now().UTC()

	runOK := hygieneOK
	for _, s := range []checks.Suite{checks.SuiteSmoke, checks.SuiteConformance, checks.SuiteOffline} {
		results, ok := bySuite[s]
		if !ok {
			continue
		}
		suiteOK := true
		for _, r := range results {
			if o.expectRed {
				if !isRed(r, len(o.tests) > 0) {
					suiteOK = false
					fmt.Fprintf(a.stderr, "red run: %s did not fail as expected\n", r.Name)
				}
			} else if !r.Verdict.Passing() {
				suiteOK = false
			}
		}
		runOK = runOK && suiteOK
		rec.Suites = append(rec.Suites, SuiteResult{Suite: s, Verdict: verdictWord(suiteOK), Checks: results})
	}
	rec.Verdict = verdictWord(runOK)

	retention := cfg.Evidence.RetentionDays
	store, note := a.store(o, lab, retention)
	if o.local {
		store.S3 = nil
		note = "local run: the record stays pending until upload-pending"
	}
	res, err := store.Save(ctx, rec, o.artefacts)
	if err != nil {
		fmt.Fprintf(a.stderr, "record not written: %v\n", err)
		return exitFail
	}
	fmt.Fprintf(a.stdout, "run %s mode %s verdict %s\n", rec.RunID, rec.Mode, rec.Verdict)
	a.printSaved(res, note)
	if !runOK {
		return exitFail
	}
	return exitPass
}

// execute runs one check, after its preparation when it has one: the
// preparation sees the earlier results of the run, its options reach this
// check only, and its cleanup runs after the check. A failed preparation is
// the check's verdict error, and the check does not run.
func (a *app) execute(ctx context.Context, c checks.Check, env *checks.Env) checks.Result {
	prep, ok := a.registry.Preparation(c.Name)
	if !ok {
		return checks.Execute(ctx, c, env)
	}
	started := time.Now().UTC()
	opts, cleanup, err := prep(ctx, env)
	if cleanup != nil {
		defer cleanup()
	}
	if err != nil {
		return checks.Result{Name: c.Name, Suite: c.Suite, Verdict: checks.Error, StartedAt: started, EndedAt: time.Now().UTC(),
			Observations: []string{"preparation failed: " + err.Error()}}
	}
	own := *env
	own.Options = make(map[string]string, len(env.Options)+len(opts))
	for k, v := range env.Options {
		own.Options[k] = v
	}
	for k, v := range opts {
		own.Options[k] = v
	}
	return checks.Execute(ctx, c, &own)
}

// reservedOptions are set by the runner itself and cannot be given with --option.
var reservedOptions = map[string]bool{"expect-red": true, "tests": true}

// parseCheckOptions parses the --option <name>=<value> inputs of the
// scenarios (test-branch revisions, tool commands, time limits). Values name
// files or revisions, never secrets.
func parseCheckOptions(raw []string) (map[string]string, error) {
	out := map[string]string{}
	for _, r := range raw {
		k, v, ok := strings.Cut(r, "=")
		if !ok || k == "" || v == "" {
			return nil, fmt.Errorf("--option %q is not <name>=<value>", r)
		}
		if reservedOptions[k] {
			return nil, fmt.Errorf("--option %s is set by the runner", k)
		}
		out[k] = v
	}
	return out, nil
}

// labEnvVars name the environment variables that pass check options of a
// lab run: paths of files in the run's in-memory directory, never values.
var labEnvVars = map[string]string{
	labkit.OptionHarborCredentials: "OFFICINA_CONFORMANCE_HARBOR_CREDENTIALS",
	labkit.OptionDeployerState:     "OFFICINA_CONFORMANCE_DEPLOYER_STATE",
	labkit.OptionContainerEngine:   "OFFICINA_CONFORMANCE_CONTAINER_ENGINE",
	labkit.OptionOperator:          "OFFICINA_CONFORMANCE_OPERATOR",
}

// setLabEnv passes the lab under test to the smoke checks and conformance
// scenarios: the lab file, the deployer image, the lab's revision, the
// object store endpoint, the cluster credential named by KUBECONFIG and the
// options of labEnvVars.
func setLabEnv(env *checks.Env, o *options, lab *driver.LabFile, revision string, getenv func(string) string) {
	env.Options[labkit.OptionLabFile] = o.lab
	if o.deployerImage != "" {
		env.Options[labkit.OptionDeployerImage] = o.deployerImage
	}
	env.Options[gitops.OptionGitRevision] = revision
	env.S3.URL = o.s3Endpoint
	if env.S3.URL == "" {
		env.S3.URL = "https://s3." + lab.DNSZone
	}
	env.Kube.Kubeconfig = getenv("KUBECONFIG")
	for opt, name := range labEnvVars {
		if v := getenv(name); v != "" {
			env.Options[opt] = v
		}
	}
}

func (a *app) printSaved(res SaveResult, note string) {
	if res.Uploaded {
		fmt.Fprintf(a.stdout, "stored %s sha256 %s\n", res.Key, res.SHA256)
		return
	}
	fmt.Fprintf(a.stdout, "pending %s sha256 %s (key %s)\n", res.PendingPath, res.SHA256, res.Key)
	if res.UploadError != nil {
		fmt.Fprintf(a.stderr, "upload failed, the record stays pending: %v\n", res.UploadError)
	} else if note != "" {
		fmt.Fprintln(a.stderr, note)
	}
}

func verdictWord(ok bool) string {
	if ok {
		return "pass"
	}
	return "fail"
}

// isRed reports whether a check failed as a red run expects. For the unit-test
// check with named tests, every named test must fail or fail to build.
func isRed(r checks.Result, namedTests bool) bool {
	if r.Verdict == checks.Pass {
		return false
	}
	if !namedTests || r.Name != "ci.unit" {
		return true
	}
	raw, err := json.Marshal(r.Details["tests"])
	if err != nil {
		return false
	}
	var tests []struct {
		Result string `json:"result"`
	}
	if err := json.Unmarshal(raw, &tests); err != nil || len(tests) == 0 {
		return false
	}
	for _, t := range tests {
		if t.Result != "fail" && t.Result != "build-error" {
			return false
		}
	}
	return true
}

func (a *app) uploadPending(ctx context.Context, args []string) int {
	o, err := parseOptions(args, flagSet("--lab", "--state", "--s3-endpoint", "--web-identity-token-file"))
	if err != nil {
		return a.refuse("%v", err)
	}
	if len(o.names) > 0 {
		return a.refuse("unexpected arguments %v", o.names)
	}
	var lab *driver.LabFile
	retention := 0
	if o.lab != "" {
		if lab, _, err = loadLabFile(o.lab); err != nil {
			return a.refuse("lab file: %v", err)
		}
		cfg, err := readLabConfig(lab.Config)
		if err != nil {
			return a.refuse("%v", err)
		}
		retention = cfg.Evidence.RetentionDays
	}
	store, note := a.store(o, lab, retention)
	if store.S3 == nil {
		return a.refuse("%s", note)
	}
	results, errs := store.UploadPending(ctx)
	for _, r := range results {
		fmt.Fprintf(a.stdout, "stored %s sha256 %s\n", r.Key, r.SHA256)
	}
	for _, e := range errs {
		fmt.Fprintf(a.stderr, "not uploaded: %v\n", e)
	}
	if len(errs) > 0 {
		return exitFail
	}
	if len(results) == 0 {
		fmt.Fprintln(a.stdout, "no pending record")
	}
	return exitPass
}

func (a *app) check(ctx context.Context, args []string) int {
	o, err := parseOptions(args, flagSet("--result", "--range", "--build-only", "--include-untracked", "--repo"))
	if err != nil {
		return a.refuse("%v", err)
	}
	if len(o.names) == 0 {
		return a.refuse("name at least one check")
	}
	selected, err := a.selectChecks(nil, o.names)
	if err != nil {
		return a.refuse("%v", err)
	}
	repo, err := a.repo(o.repo)
	if err != nil {
		return a.refuse("%v", err)
	}
	env := &checks.Env{RunID: newRunID(), RepoRoot: repo, Options: map[string]string{}}
	if o.gitRange != "" {
		env.Options["range"] = o.gitRange
	}
	if o.buildOnly {
		env.Options["build-only"] = "true"
	}
	if o.includeUntracked {
		env.Options["include-untracked"] = "true"
	}
	var results []checks.Result
	ok := true
	for _, c := range selected {
		r := checks.Execute(ctx, c, env)
		results = append(results, r)
		ok = ok && r.Verdict.Passing()
		fmt.Fprintf(a.stdout, "%-5s %s\n", r.Verdict, r.Name)
		for _, obs := range r.Observations {
			fmt.Fprintf(a.stdout, "      %s\n", obs)
		}
	}
	if o.result != "" {
		var doc any = results
		if len(results) == 1 {
			doc = results[0]
		}
		data, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			fmt.Fprintf(a.stderr, "result: %v\n", err)
			return exitFail
		}
		if err := os.WriteFile(o.result, append(data, '\n'), 0o600); err != nil {
			fmt.Fprintf(a.stderr, "result: %v\n", err)
			return exitFail
		}
	}
	if !ok {
		return exitFail
	}
	return exitPass
}
