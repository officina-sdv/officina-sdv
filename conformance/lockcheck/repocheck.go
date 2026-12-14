// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"helm.sh/helm/v4/pkg/chart/common"
	"helm.sh/helm/v4/pkg/chart/common/util"
	"helm.sh/helm/v4/pkg/chart/loader"
	chartv2 "helm.sh/helm/v4/pkg/chart/v2"
	"helm.sh/helm/v4/pkg/engine"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
)

// RuleRender reports a chart that could not be rendered for the reference check.
const RuleRender = "render"

// LabValues are the lab values every chart is rendered with.
const LabValues = "conformance/testdata/charts/lab-values.yaml"

// Directories whose Ansible, add-on and OpenTofu inputs are checked against the lock.
var inputDirs = []string{"bootloader/ansible", "bootloader/addons", "bootloader/tofu"}

func init() {
	checks.Register(checks.Check{Name: "ci.lockcheck", Suite: checks.SuiteOffline, Run: runRepository})
}

// runRepository runs the lock check on a repository checkout. The option
// "image-dir" names the extracted file system of a built deployer image.
func runRepository(_ context.Context, env *checks.Env) (checks.Report, error) {
	root := env.RepoRoot
	if root == "" {
		return checks.Report{}, errors.New("no repository root")
	}
	lockPath := filepath.Join(root, LockFile)
	if _, err := os.Stat(lockPath); errors.Is(err, os.ErrNotExist) {
		return checks.Report{
			Verdict:      checks.Fail,
			Observations: []string{LockFile + " is missing: there is no component lock to check"},
		}, nil
	}
	tmp, err := os.MkdirTemp("", "lockcheck-render-")
	if err != nil {
		return checks.Report{}, err
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	in := LockInput{
		LockPath:      lockPath,
		ApprovalsPath: filepath.Join(root, ApprovalsFile),
		Root:          root,
		SBOMDir:       filepath.Join(root, SBOMDir),
		ImageDir:      env.Option("image-dir"),
	}
	rendered, renderFindings, err := renderCharts(root, tmp)
	if err != nil {
		return checks.Report{}, err
	}
	in.Rendered = rendered
	rep, err := LockCheck(in)
	if err != nil {
		return checks.Report{}, err
	}
	rep.Findings = append(rep.Findings, renderFindings...)
	inputFindings, err := checkInputs(root, in)
	if err != nil {
		return checks.Report{}, err
	}
	rep.Findings = append(rep.Findings, inputFindings...)
	// The committed bill of materials is the one the lock, the approvals and
	// the deployer's package list give.
	bom, err := CheckBOM(root)
	if err != nil {
		bom = []Finding{{Rule: RuleBOM, Message: "the bill of materials cannot be generated: " + err.Error()}}
	}
	rep.Findings = append(rep.Findings, bom...)
	// The licence inventory lists the deployer's snapshot packages.
	inv, err := CheckInventory(root)
	if err != nil {
		inv = []Finding{{Rule: RuleInventory, Message: err.Error()}}
	}
	rep.Findings = append(rep.Findings, inv...)
	// Argo CD renders the charts from Git: every dependency archive is
	// committed and is the locked one.
	deps, err := CheckChartDependencies(root)
	if err != nil {
		deps = []Finding{{Rule: RuleChartDependency, Message: err.Error()}}
	}
	rep.Findings = append(rep.Findings, deps...)
	return reportOf(rep, len(rendered)), nil
}

func reportOf(rep *LockReport, charts int) checks.Report {
	obs := make([]string, 0, len(rep.Findings))
	findings := make([]any, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		obs = append(obs, f.String())
		findings = append(findings, map[string]any{"component": f.Component, "rule": f.Rule, "message": f.Message})
	}
	elected := map[string]any{}
	for k, v := range rep.Elected {
		elected[k] = v
	}
	v := checks.Pass
	if len(rep.Findings) > 0 {
		v = checks.Fail
	}
	return checks.Report{
		Verdict:      v,
		Observations: obs,
		Details:      map[string]any{"findings": findings, "elected": elected, "renderedCharts": charts},
	}
}

// renderCharts renders every chart under charts/ with the lab values and
// writes each chart's manifests to one file in dir.
func renderCharts(root, dir string) ([]string, []Finding, error) {
	var chartDirs []string
	err := filepath.WalkDir(filepath.Join(root, "charts"), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return fs.SkipAll
			}
			return err
		}
		if !d.IsDir() && d.Name() == "Chart.yaml" {
			chartDirs = append(chartDirs, filepath.Dir(p))
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	sort.Strings(chartDirs)
	vals := map[string]any{}
	if v, err := common.ReadValuesFile(filepath.Join(root, LabValues)); err == nil {
		vals = v
	}
	var files []string
	var findings []Finding
	for i, cd := range chartDirs {
		rel, _ := filepath.Rel(root, cd)
		out, err := renderChart(cd, vals)
		if err != nil {
			findings = append(findings, Finding{Rule: RuleRender, Message: fmt.Sprintf("%s: %v", rel, err)})
			continue
		}
		f := filepath.Join(dir, fmt.Sprintf("%03d-%s.yaml", i, filepath.Base(cd)))
		if err := os.WriteFile(f, []byte(out), 0o600); err != nil {
			return nil, nil, err
		}
		files = append(files, f)
	}
	return files, findings, nil
}

func renderChart(dir string, vals map[string]any) (string, error) {
	ch, err := loader.Load(dir)
	if err != nil {
		return "", err
	}
	// Drop the subcharts that their conditions and tags disable, as an
	// install does, so that only what is installed is checked.
	if c, ok := ch.(*chartv2.Chart); ok {
		dropDisabled(c, vals)
	}
	rv, err := util.ToRenderValues(ch, vals, common.ReleaseOptions{Name: "lockcheck", Namespace: "lockcheck", IsInstall: true}, nil)
	if err != nil {
		return "", err
	}
	out, err := engine.Render(ch, rv)
	if err != nil {
		return "", err
	}
	names := make([]string, 0, len(out))
	for n := range out {
		if strings.HasSuffix(n, ".yaml") || strings.HasSuffix(n, ".yml") {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		b.WriteString("---\n")
		b.WriteString(out[n])
		b.WriteString("\n")
	}
	return b.String(), nil
}

// lookupBool returns the boolean at a dotted path of values.
func lookupBool(vals map[string]any, path string) (value, ok bool) {
	var cur any = vals
	for _, k := range strings.Split(path, ".") {
		m, isMap := cur.(map[string]any)
		if !isMap {
			return false, false
		}
		cur = m[k]
	}
	value, ok = cur.(bool)
	return value, ok
}

// mergedValues returns the chart's defaults with vals over them, one level
// of maps merged recursively.
func mergedValues(defaults, vals map[string]any) map[string]any {
	out := make(map[string]any, len(defaults)+len(vals))
	for k, v := range defaults {
		out[k] = v
	}
	for k, v := range vals {
		if dm, ok := out[k].(map[string]any); ok {
			if vm, ok := v.(map[string]any); ok {
				out[k] = mergedValues(dm, vm)
				continue
			}
		}
		out[k] = v
	}
	return out
}

// dropDisabled removes, recursively, the subcharts whose Chart.yaml
// condition evaluates to false with the chart's values (the first condition
// path that holds a boolean decides, as in Helm).
func dropDisabled(c *chartv2.Chart, vals map[string]any) {
	merged := mergedValues(c.Values, vals)
	enabled := map[string]bool{}
	if c.Metadata != nil {
		for _, d := range c.Metadata.Dependencies {
			name := d.Name
			if d.Alias != "" {
				name = d.Alias
			}
			for _, cond := range strings.Split(d.Condition, ",") {
				if v, ok := lookupBool(merged, strings.TrimSpace(cond)); ok {
					enabled[name] = v
					break
				}
			}
		}
	}
	var keep []*chartv2.Chart
	for _, sc := range c.Dependencies() {
		if on, decided := enabled[sc.Name()]; decided && !on {
			continue
		}
		sub, _ := merged[sc.Name()].(map[string]any)
		dropDisabled(sc, sub)
		keep = append(keep, sc)
	}
	c.SetDependencies(keep...)
}

var (
	tfImageAttr = regexp.MustCompile(`\bimage\s*=\s*"([^"$]+)"`)
	tfDigestRef = regexp.MustCompile(`"([a-z0-9.-]+(?::[0-9]+)?/[a-z0-9._/-]+@sha256:[0-9a-f]{64})"`)
)

// checkInputs checks the image references of the Ansible, add-on and
// OpenTofu inputs against the lock.
func checkInputs(root string, in LockInput) ([]Finding, error) {
	c := &checker{in: in, report: &LockReport{}, byName: map[string]*Component{}}
	if err := c.loadLock(); err != nil {
		return nil, err
	}
	c.report.Findings = nil // schema findings are already reported
	repo, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = repo.Close() }()
	for _, d := range inputDirs {
		err := filepath.WalkDir(filepath.Join(root, d), func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					return fs.SkipAll
				}
				return err
			}
			if e.IsDir() {
				if e.Name() == ".terraform" {
					return fs.SkipDir
				}
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			switch filepath.Ext(p) {
			case ".yaml", ".yml":
				data, err := repo.ReadFile(rel)
				if err != nil {
					return err
				}
				refs, err := ImageReferences(data)
				if err != nil {
					// Templated YAML (for example Jinja) is not plain YAML; it is
					// checked by its rendered form.
					return nil
				}
				for _, r := range refs {
					if !strings.Contains(r, "{{") {
						c.checkImageRef(rel, r)
					}
				}
			case ".tf":
				data, err := repo.ReadFile(rel)
				if err != nil {
					return err
				}
				seen := map[string]bool{}
				for _, m := range tfImageAttr.FindAllStringSubmatch(string(data), -1) {
					seen[m[1]] = true
					c.checkImageRef(rel, m[1])
				}
				for _, m := range tfDigestRef.FindAllStringSubmatch(string(data), -1) {
					if !seen[m[1]] {
						c.checkImageRef(rel, m[1])
					}
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return c.report.Findings, nil
}
