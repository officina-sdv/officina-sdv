// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package charts implements the offline check ci.charts: every chart lints,
// renders with the lab values and validates against the pinned Kubernetes
// schemas; every namespaced object targets a namespace that exists by the time
// it is applied; and the Argo CD controller's ClusterRole grants exactly the
// API groups and kinds that the GitOps charts render.
package charts

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// Name is the public name of the check.
const Name = "ci.charts"

// ErrNotImplemented is kept for callers written against the earlier stub.
var ErrNotImplemented = errors.New("not implemented")

const (
	rootChart       = "charts/officina-sdv"
	clusterRolePath = "bootloader/tofu/stage3-foundation/values/argocd-clusterrole.yaml"
	// DefaultValuesFile holds the lab values every chart is rendered with.
	DefaultValuesFile = "conformance/testdata/charts/lab-values.yaml"
	// KubernetesVersion is the version whose schemas the rendered output must match.
	KubernetesVersion = "1.36.5"
	waveAnnotation    = "argocd.argoproj.io/sync-wave"
)

// Object is one rendered Kubernetes object.
type Object struct {
	APIVersion string
	Kind       string
	Namespace  string
	Name       string
	// Wave is the argocd.argoproj.io/sync-wave annotation, when present.
	Wave *int
	// SourcePath is spec.source.path of an Argo CD Application.
	SourcePath string
	// HelmValues is spec.source.helm.valuesObject of an Application: the
	// values its chart is rendered with over the lab values.
	HelmValues map[string]any
	// Directory reports an Application whose source is a plain directory: it
	// has no Helm settings, or declares spec.source.directory. Unless its
	// path is a chart of the repository, it is a wave marker without a
	// chart.
	Directory bool
	// DefinesGroup, DefinesKind and DefinesPlural are spec.group,
	// spec.names.kind and spec.names.plural of a CustomResourceDefinition.
	DefinesGroup, DefinesKind, DefinesPlural string
}

func (o Object) String() string {
	if o.Namespace == "" {
		return o.Kind + "/" + o.Name
	}
	return o.Kind + " " + o.Namespace + "/" + o.Name
}

// Group returns the object's API group ("" for the core group).
func (o Object) Group() string {
	if g, _, ok := strings.Cut(o.APIVersion, "/"); ok {
		return g
	}
	return ""
}

// Application is the rendered content of one Argo CD Application, in apply
// order, with its sync wave.
type Application struct {
	Name    string
	Wave    int
	Objects []Object
}

// Rule is one API group and resource that a ClusterRole grants.
type Rule struct {
	APIGroup string
	Resource string
}

func (r Rule) String() string {
	if r.APIGroup == "" {
		return r.Resource + " (core group)"
	}
	return r.Resource + "." + r.APIGroup
}

// Renderer lints and renders charts.
type Renderer interface {
	Lint(ctx context.Context, chartDir string) error
	Render(ctx context.Context, chartDir, valuesFile string) ([]byte, error)
}

// ValuesRenderer renders a chart with several values files, later files
// overriding earlier ones. A Renderer that implements it renders each
// Application's chart with the Application's own values over the lab values.
type ValuesRenderer interface {
	RenderWith(ctx context.Context, chartDir string, valuesFiles []string) ([]byte, error)
}

// SchemaValidator validates rendered manifests against the Kubernetes schemas.
type SchemaValidator interface {
	Validate(ctx context.Context, manifests []byte) error
}

// Options configures one run of the check.
type Options struct {
	RepoRoot string
	// ValuesFile is the single value set used when ValueSets is empty,
	// compared with the base ClusterRole.
	ValuesFile string
	// ValueSets renders every chart once per set; with a set, the
	// Renderer must also be a ValuesRenderer.
	ValueSets []ValueSet
	Renderer  Renderer
	Validator SchemaValidator
}

// ValueSet is one set of values that the charts are rendered with, and the
// ClusterRole files whose rules Argo CD's controller holds on a lab with
// those values.
type ValueSet struct {
	Name string
	// Profile names the lab profile of the set: its component values are
	// passed to the charts over ValuesFiles, and the profile invariants are
	// checked on what the set renders. Empty for a set without a profile.
	Profile string
	// ValuesFiles are absolute paths, later files overriding earlier ones.
	ValuesFiles []string
	// ChartValuesFiles are absolute paths of files passed after ValuesFiles
	// to one chart only, by the chart's path relative to the repository
	// root: a profile's values as a lab passes them to that chart.
	ChartValuesFiles map[string][]string
	// ClusterRoleFiles are relative to the repository root; their rules add up.
	ClusterRoleFiles []string
}

// files returns the values files of a chart in this set.
func (s ValueSet) files(chart string) []string {
	return append(slices.Clone(s.ValuesFiles), s.ChartValuesFiles[chart]...)
}

const (
	// ConformanceValuesFile enables conformance over the lab values.
	ConformanceValuesFile      = "conformance/testdata/charts/lab-values-conformance.yaml"
	conformanceClusterRolePath = "bootloader/tofu/stage3-foundation/values/argocd-clusterrole-conformance.yaml"
)

// DefaultValueSets returns the five value sets of the profiles: small with
// conformance, minimum and reference with and without. Each renders the
// lab values (plus conformance where enabled) with the profile's component
// values, and grants the base rules, the conformance rules where enabled
// and the profile's own rules.
func DefaultValueSets(repoRoot string) []ValueSet {
	lab := filepath.Join(repoRoot, filepath.FromSlash(DefaultValuesFile))
	conf := filepath.Join(repoRoot, filepath.FromSlash(ConformanceValuesFile))
	sets := make([]ValueSet, 0, len(profileSets))
	for _, ps := range profileSets {
		s := ValueSet{Name: ps.profile, Profile: ps.profile, ValuesFiles: []string{lab}, ClusterRoleFiles: []string{clusterRolePath}}
		if ps.conformance {
			s.Name += "-conformance"
			s.ValuesFiles = append(s.ValuesFiles, conf)
			s.ClusterRoleFiles = append(s.ClusterRoleFiles, conformanceClusterRolePath)
		}
		s.ClusterRoleFiles = append(s.ClusterRoleFiles, ProfileClusterRolePath(ps.profile))
		sets = append(sets, s)
	}
	return sets
}

// ExpectedCharts returns the charts the repository must hold, relative to the
// repository root.
func ExpectedCharts() []string {
	out := []string{rootChart, "charts/officina-sweeper"}
	for _, c := range []string{"namespaces", "admission", "secret-stores", "databases", "object-store",
		"identity", "workflows", "audit", "handshake", "conformance", "smoke"} {
		out = append(out, "charts/platform/"+c)
	}
	return out
}

// PreGitOpsNamespaces returns the namespaces that exist before the first
// GitOps wave: those Kubernetes creates and those the deployer stages create.
func PreGitOpsNamespaces() []string {
	return []string{
		// Kubernetes
		"kube-system", "default", "kube-public", "kube-node-lease",
		// stage 1
		"cilium-secrets",
		// stage 2
		"local-path-storage", "cert-manager", "officina-gateway",
		// stage 3
		"officina-system", "openbao", "harbor", "external-secrets", "argocd", "officina-sweeper",
	}
}

// ParseObjects parses a multi-document YAML stream of rendered manifests.
func ParseObjects(data []byte) ([]Object, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var out []Object
	for {
		var doc struct {
			APIVersion string `yaml:"apiVersion"`
			Kind       string `yaml:"kind"`
			Metadata   struct {
				Name        string            `yaml:"name"`
				Namespace   string            `yaml:"namespace"`
				Annotations map[string]string `yaml:"annotations"`
			} `yaml:"metadata"`
			Spec struct {
				Group string `yaml:"group"`
				Names struct {
					Kind   string `yaml:"kind"`
					Plural string `yaml:"plural"`
				} `yaml:"names"`
				Source struct {
					Path string `yaml:"path"`
					Helm *struct {
						ValuesObject map[string]any `yaml:"valuesObject"`
					} `yaml:"helm"`
					Directory *yaml.Node `yaml:"directory"`
				} `yaml:"source"`
			} `yaml:"spec"`
		}
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("parse manifests: %w", err)
		}
		if doc.Kind == "" && doc.APIVersion == "" {
			continue // empty document
		}
		if isHelmTest(doc.Metadata.Annotations[helmHookAnnotation]) {
			continue // Argo CD never applies Helm test hooks
		}
		o := Object{APIVersion: doc.APIVersion, Kind: doc.Kind, Namespace: doc.Metadata.Namespace,
			Name: doc.Metadata.Name, SourcePath: doc.Spec.Source.Path}
		if h := doc.Spec.Source.Helm; h != nil {
			o.HelmValues = h.ValuesObject
		}
		// Argo CD removes a directory section that only holds defaults, so
		// the charts declare none: a source path without Helm settings is a
		// plain directory too.
		o.Directory = doc.Spec.Source.Directory != nil ||
			(doc.Kind == "Application" && doc.Spec.Source.Path != "" && doc.Spec.Source.Helm == nil)
		if doc.Kind == "CustomResourceDefinition" {
			o.DefinesGroup, o.DefinesKind, o.DefinesPlural = doc.Spec.Group, doc.Spec.Names.Kind, doc.Spec.Names.Plural
		}
		if w, ok := doc.Metadata.Annotations[waveAnnotation]; ok {
			n, err := strconv.Atoi(strings.TrimSpace(w))
			if err != nil {
				return nil, fmt.Errorf("%s: sync wave %q: %w", o, w, err)
			}
			o.Wave = &n
		}
		out = append(out, o)
	}
}

const helmHookAnnotation = "helm.sh/hook"

// isHelmTest reports whether a helm.sh/hook annotation names a test hook.
func isHelmTest(hooks string) bool {
	for _, h := range strings.Split(hooks, ",") {
		if h = strings.TrimSpace(h); h == "test" || h == "test-success" || h == "test-failure" {
			return true
		}
	}
	return false
}

var appFile = regexp.MustCompile(`^(-?[0-9]+)-([a-z0-9][-a-z0-9]*)\.ya?ml$`)

// LoadApplicationsDir reads rendered Applications from files named
// <wave>-<application>.yaml.
func LoadApplicationsDir(dir string) ([]Application, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var apps []Application
	for _, e := range entries {
		m := appFile.FindStringSubmatch(e.Name())
		if e.IsDir() || m == nil {
			continue
		}
		wave, _ := strconv.Atoi(m[1])
		data, err := os.ReadFile(filepath.Join(dir, e.Name())) //nolint:gosec // fixture directory
		if err != nil {
			return nil, err
		}
		objs, err := ParseObjects(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		apps = append(apps, Application{Name: m[2], Wave: wave, Objects: objs})
	}
	sortApps(apps)
	return apps, nil
}

func sortApps(apps []Application) {
	sort.SliceStable(apps, func(i, j int) bool {
		if apps[i].Wave != apps[j].Wave {
			return apps[i].Wave < apps[j].Wave
		}
		return apps[i].Name < apps[j].Name
	})
}

// CheckOrder returns one finding per object whose namespace does not exist
// when the object is applied: a namespace counts as existing when an earlier
// stage created it, when an Application of an earlier or the same wave creates
// it, or, inside one Application, when its Namespace sorts before the object.
func CheckOrder(apps []Application) ([]string, error) {
	apps = slices.Clone(apps)
	sortApps(apps)
	pre := map[string]bool{}
	for _, ns := range PreGitOpsNamespaces() {
		pre[ns] = true
	}
	// Wave and Application that create each namespace.
	type creator struct {
		wave int
		app  string
	}
	created := map[string]creator{}
	for _, a := range apps {
		for _, o := range a.Objects {
			if o.Kind == "Namespace" && o.Group() == "" {
				if c, ok := created[o.Name]; !ok || a.Wave < c.wave {
					created[o.Name] = creator{a.Wave, a.Name}
				}
			}
		}
	}
	var findings []string
	for _, a := range apps {
		seen := map[string]bool{}
		for _, o := range a.Objects {
			if o.Kind == "Namespace" && o.Group() == "" {
				seen[o.Name] = true
				continue
			}
			ns := o.Namespace
			if ns == "" || pre[ns] || seen[ns] {
				continue
			}
			c, ok := created[ns]
			switch {
			case !ok:
				findings = append(findings, fmt.Sprintf("%s (Application %s, wave %d): namespace %s is created by no stage and no wave", o, a.Name, a.Wave, ns))
			case c.wave > a.Wave:
				findings = append(findings, fmt.Sprintf("%s (Application %s, wave %d): namespace %s is only created in wave %d by Application %s", o, a.Name, a.Wave, ns, c.wave, c.app))
			case c.app == a.Name:
				findings = append(findings, fmt.Sprintf("%s (Application %s, wave %d): sorts before its namespace %s", o, a.Name, a.Wave, ns))
			}
		}
	}
	return findings, nil
}

// resource returns the plural resource name of a kind.
func resource(kind string) string {
	k := strings.ToLower(kind)
	switch {
	case k == "endpoints":
		return k
	case strings.HasSuffix(k, "y") && len(k) > 1 && !strings.ContainsRune("aeiou", rune(k[len(k)-2])):
		return k[:len(k)-1] + "ies"
	case strings.HasSuffix(k, "s"), strings.HasSuffix(k, "x"), strings.HasSuffix(k, "ch"), strings.HasSuffix(k, "sh"):
		return k + "es"
	default:
		return k + "s"
	}
}

// DeriveRules returns the API groups and resources of the rendered objects.
// A kind that a rendered CRD defines takes the CRD's plural; any other kind
// the regular English plural.
func DeriveRules(objs []Object) ([]Rule, error) {
	plurals := map[string]string{}
	for _, o := range objs {
		if o.DefinesKind != "" && o.DefinesPlural != "" {
			plurals[o.DefinesGroup+"/"+o.DefinesKind] = o.DefinesPlural
		}
	}
	set := map[Rule]bool{}
	for _, o := range objs {
		if o.Kind == "" {
			return nil, fmt.Errorf("object %s/%s has no kind", o.APIVersion, o.Name)
		}
		res, ok := plurals[o.Group()+"/"+o.Kind]
		if !ok {
			res = resource(o.Kind)
		}
		set[Rule{APIGroup: o.Group(), Resource: res}] = true
	}
	return sortedRules(set), nil
}

// ParseClusterRole returns the API groups and resources a ClusterRole grants.
func ParseClusterRole(data []byte) ([]Rule, error) {
	var cr struct {
		Kind  string `yaml:"kind"`
		Rules []struct {
			APIGroups []string `yaml:"apiGroups"`
			Resources []string `yaml:"resources"`
		} `yaml:"rules"`
	}
	if err := yaml.Unmarshal(data, &cr); err != nil {
		return nil, fmt.Errorf("parse ClusterRole: %w", err)
	}
	if cr.Kind != "ClusterRole" {
		return nil, fmt.Errorf("parse ClusterRole: kind %q", cr.Kind)
	}
	set := map[Rule]bool{}
	for _, r := range cr.Rules {
		for _, g := range r.APIGroups {
			for _, res := range r.Resources {
				set[Rule{APIGroup: g, Resource: res}] = true
			}
		}
	}
	return sortedRules(set), nil
}

func sortedRules(set map[Rule]bool) []Rule {
	out := make([]Rule, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].APIGroup != out[j].APIGroup {
			return out[i].APIGroup < out[j].APIGroup
		}
		return out[i].Resource < out[j].Resource
	})
	return out
}

// CompareRules returns one finding per rule granted but not derived, or
// derived but not granted.
func CompareRules(derived, maintained []Rule) ([]string, error) {
	var findings []string
	for _, r := range derived {
		if !slices.Contains(maintained, r) {
			findings = append(findings, fmt.Sprintf("ClusterRole officina-argocd-controller lacks %s, which the charts render", r))
		}
	}
	for _, r := range maintained {
		if !slices.Contains(derived, r) {
			findings = append(findings, fmt.Sprintf("ClusterRole officina-argocd-controller grants %s, which no chart renders", r))
		}
	}
	return findings, nil
}

// renderWithValues renders an Application's chart with its values over the
// value set's files, validates the output and returns its objects. It
// returns nil when the renderer cannot take several values files.
func renderWithValues(ctx context.Context, opt Options, set ValueSet, chart string, values map[string]any) ([]Object, error) {
	vr, ok := opt.Renderer.(ValuesRenderer)
	if !ok {
		return nil, nil
	}
	data, err := yaml.Marshal(values)
	if err != nil {
		return nil, err
	}
	f, err := os.CreateTemp("", "application-values-*.yaml")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	files := append(set.files(chart), f.Name())
	out, err := vr.RenderWith(ctx, filepath.Join(opt.RepoRoot, filepath.FromSlash(chart)), files)
	if err != nil {
		return nil, fmt.Errorf("render %s with its values: %w", chart, err)
	}
	if err := opt.Validator.Validate(ctx, out); err != nil {
		return nil, fmt.Errorf("%s with its values: schema validation against Kubernetes %s: %w", chart, KubernetesVersion, err)
	}
	if set.Profile != "" {
		// What a lab of this profile renders: the Application's values
		// carry the profile's component values.
		if f := ProfileInvariants(out); len(f) > 0 {
			return nil, fmt.Errorf("%s with its values: %s", chart, strings.Join(f, "; "))
		}
	}
	return ParseObjects(out)
}

// valueSets returns the value sets of a run: the explicit sets, or the single
// values file with the base ClusterRole.
func (opt Options) valueSets() []ValueSet {
	if len(opt.ValueSets) > 0 {
		return opt.ValueSets
	}
	var files []string
	if opt.ValuesFile != "" {
		files = []string{opt.ValuesFile}
	}
	return []ValueSet{{ValuesFiles: files, ClusterRoleFiles: []string{clusterRolePath}}}
}

// renderSet renders a chart with a value set's files.
func (opt Options) renderSet(ctx context.Context, chart string, set ValueSet) ([]byte, error) {
	dir := filepath.Join(opt.RepoRoot, filepath.FromSlash(chart))
	if len(opt.ValueSets) == 0 {
		f := ""
		if len(set.ValuesFiles) > 0 {
			f = set.ValuesFiles[0]
		}
		return opt.Renderer.Render(ctx, dir, f)
	}
	vr, ok := opt.Renderer.(ValuesRenderer)
	if !ok {
		return nil, errors.New("the renderer cannot render with a value set")
	}
	return vr.RenderWith(ctx, dir, set.files(chart))
}

// setResult is what one value set renders: its findings, the rules it
// derives and the rules its ClusterRole files grant.
type setResult struct {
	set          ValueSet
	findings     []string
	applications int
	derived      []Rule
	maintained   []Rule
	rolesRead    bool
}

// Check runs the check.
func Check(ctx context.Context, opt Options) (checks.Report, error) {
	var findings []string
	var linted []string
	present := 0
	for _, chart := range ExpectedCharts() {
		dir := filepath.Join(opt.RepoRoot, filepath.FromSlash(chart))
		if _, err := os.Stat(filepath.Join(dir, "Chart.yaml")); err != nil {
			findings = append(findings, fmt.Sprintf("%s: chart missing (no Chart.yaml)", chart))
			continue
		}
		present++
		if err := opt.Renderer.Lint(ctx, dir); err != nil {
			findings = append(findings, fmt.Sprintf("%s: lint: %v", chart, err))
			continue
		}
		linted = append(linted, chart)
	}

	details := map[string]any{"chartsExpected": len(ExpectedCharts()), "chartsPresent": present}
	profiled := false
	for _, set := range opt.valueSets() {
		profiled = profiled || set.Profile != ""
	}
	if profiled {
		findings = append(findings, CheckProfiles(opt.RepoRoot)...)
		names, err := ProfileNameFindings(opt.RepoRoot)
		if err != nil {
			return checks.Report{}, err
		}
		findings = append(findings, names...)
	}
	var results []*setResult
	for _, set := range opt.valueSets() {
		if set.Profile != "" {
			files, cleanup, err := profileValuesFiles(opt.RepoRoot, set.Profile, linted)
			if err != nil {
				findings = append(findings, fmt.Sprintf("value set %s: profile %s: %v", set.Name, set.Profile, err))
				continue
			}
			defer cleanup()
			set.ChartValuesFiles = files
		}
		r := checkSet(ctx, opt, set, linted)
		results = append(results, r)
		findings = append(findings, r.findings...)
		details["applications"] = r.applications
	}
	findings = append(findings, compareSets(results)...)
	// Argo CD's watch list must be generated from the current ClusterRole
	// files of its controller.
	watch, err := ArgoCDInclusionsFindings(opt.RepoRoot)
	if err != nil {
		return checks.Report{}, err
	}
	findings = append(findings, watch...)
	if len(opt.ValueSets) > 0 {
		names := make([]string, 0, len(results))
		for _, r := range results {
			names = append(names, r.set.Name)
		}
		details["valueSets"] = names
	}

	if len(findings) > 0 {
		return checks.Report{Verdict: checks.Fail, Details: details, Observations: findings}, nil
	}
	return checks.Report{Verdict: checks.Pass, Details: details}, nil
}

// label prefixes a finding with its value set, when the set has a name.
func (r *setResult) label(s string) string {
	if r.set.Name == "" {
		return s
	}
	return "value set " + r.set.Name + ": " + s
}

// compareSets compares each set's ClusterRole with the rules that set
// derives. A rule granted but not derived is named with the sets that do
// derive it, so a base rule that only the conformance set needs is refused
// as such.
func compareSets(results []*setResult) []string {
	var findings []string
	for _, r := range results {
		if !r.rolesRead || r.derived == nil {
			continue
		}
		for _, rule := range r.derived {
			if !slices.Contains(r.maintained, rule) {
				findings = append(findings, r.label(fmt.Sprintf("ClusterRole officina-argocd-controller lacks %s, which the charts render", rule)))
			}
		}
		for _, rule := range r.maintained {
			if slices.Contains(r.derived, rule) {
				continue
			}
			var others []string
			for _, o := range results {
				if o != r && o.set.Name != "" && slices.Contains(o.derived, rule) {
					others = append(others, o.set.Name)
				}
			}
			if len(others) > 0 {
				findings = append(findings, r.label(fmt.Sprintf("ClusterRole officina-argocd-controller grants %s, which only value set %s renders (%s)",
					rule, strings.Join(others, ", "), strings.Join(r.set.ClusterRoleFiles, ", "))))
				continue
			}
			findings = append(findings, r.label(fmt.Sprintf("ClusterRole officina-argocd-controller grants %s, which no chart renders", rule)))
		}
	}
	return findings
}

// checkSet renders every linted chart with one value set, checks the
// namespace order of its waves and derives the controller's rules.
func checkSet(ctx context.Context, opt Options, set ValueSet, linted []string) *setResult {
	res := &setResult{set: set}
	rendered := map[string][]Object{}
	for _, chart := range linted {
		out, err := opt.renderSet(ctx, chart, set)
		if err != nil {
			res.findings = append(res.findings, res.label(fmt.Sprintf("%s: render: %v", chart, err)))
			continue
		}
		if set.Profile != "" {
			for _, f := range ProfileInvariants(out) {
				res.findings = append(res.findings, res.label(chart+": "+f))
			}
		}
		if err := opt.Validator.Validate(ctx, out); err != nil {
			res.findings = append(res.findings, res.label(fmt.Sprintf("%s: schema validation against Kubernetes %s: %v", chart, KubernetesVersion, err)))
			continue
		}
		objs, err := ParseObjects(out)
		if err != nil {
			res.findings = append(res.findings, res.label(fmt.Sprintf("%s: %v", chart, err)))
			continue
		}
		rendered[chart] = objs
	}

	root, ok := rendered[rootChart]
	if !ok {
		return res
	}
	var apps []Application
	var gitops []Object
	for _, o := range root {
		if o.Kind != "Application" || o.Group() != "argoproj.io" {
			continue
		}
		wave := 0
		if o.Wave != nil {
			wave = *o.Wave
		}
		chart := strings.TrimSuffix(o.SourcePath, "/")
		child, ok := rendered[chart]
		if o.Directory && !ok && !slices.Contains(ExpectedCharts(), chart) {
			// A wave marker: a plain directory without manifests.
			apps = append(apps, Application{Name: o.Name, Wave: wave})
			continue
		}
		if !ok && o.SourcePath != "" && !slices.Contains(ExpectedCharts(), chart) {
			res.findings = append(res.findings, res.label(fmt.Sprintf("Application %s: source path %s is not a chart of this repository", o.Name, o.SourcePath)))
		}
		if ok && len(o.HelmValues) > 0 {
			objs, err := renderWithValues(ctx, opt, set, chart, o.HelmValues)
			if err != nil {
				res.findings = append(res.findings, res.label(fmt.Sprintf("Application %s: %v", o.Name, err)))
			} else if objs != nil {
				child = objs
			}
		}
		apps = append(apps, Application{Name: o.Name, Wave: wave, Objects: child})
		gitops = append(gitops, child...)
	}
	res.applications = len(apps)
	order, _ := CheckOrder(apps)
	for _, f := range order {
		res.findings = append(res.findings, res.label(f))
	}

	derived, err := DeriveRules(gitops)
	if err != nil {
		res.findings = append(res.findings, res.label(err.Error()))
	}
	res.derived = derived
	if res.derived == nil {
		res.derived = []Rule{}
	}
	granted := map[Rule]bool{}
	res.rolesRead = true
	for _, p := range set.ClusterRoleFiles {
		data, err := os.ReadFile(filepath.Join(opt.RepoRoot, filepath.FromSlash(p))) //nolint:gosec // a file of the repository
		if err != nil {
			res.findings = append(res.findings, res.label(fmt.Sprintf("%s: %v", p, err)))
			res.rolesRead = false
			continue
		}
		rules, err := ParseClusterRole(data)
		if err != nil {
			res.findings = append(res.findings, res.label(fmt.Sprintf("%s: %v", p, err)))
			res.rolesRead = false
			continue
		}
		for _, r := range rules {
			granted[r] = true
		}
	}
	res.maintained = sortedRules(granted)
	return res
}

func init() {
	checks.Register(checks.Check{
		Name:  Name,
		Suite: checks.SuiteOffline,
		Run: func(ctx context.Context, env *checks.Env) (checks.Report, error) {
			return Check(ctx, Options{
				RepoRoot:  env.RepoRoot,
				ValueSets: DefaultValueSets(env.RepoRoot),
				Renderer:  HelmRenderer{},
				Validator: KubeconformValidator{},
			})
		},
	})
}
