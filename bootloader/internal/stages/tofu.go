// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// TofuRunner plans and applies the OpenTofu stage modules. A stage whose
// module is not part of this release has no changes.
//
// With a cluster, the module's kubernetes state backend is used, with its
// state lock, through the run's credential. Without one (a fresh lab) there
// is no backend to lock or read: the modules are copied next to the plan
// file, the backend is overridden by a local, empty state, and the plan runs
// without a lock and without refresh, so every resource is a creation and
// neither a Lease nor any other cluster object is touched.
//
// OpenTofu's working data and the variable file go next to the plan file, on
// the state volume; the shipped module directories are never written.
type TofuRunner struct {
	Binary string
	// ModulesDir holds one directory per stage module, and the shared
	// modules they use.
	ModulesDir string
	// Kubeconfig is the run's credential for the kubernetes state backend;
	// empty on a fresh lab.
	Kubeconfig string
	// Vars are the input variables of each stage (none is secret).
	Vars map[string]map[string]any
}

// Modules maps each OpenTofu stage to its module directory.
var Modules = map[string]string{"stage2": "stage2-cluster-infra", "stage3": "stage3-foundation"}

const noTofuChanges = `{"format_version": "1.2", "resource_changes": []}`

// freshBackendOverride replaces the kubernetes backend by a local state file.
const freshBackendOverride = "officina_fresh_backend_override.tf"

// Plan implements the planner's OpenTofu runner with the runner's variables.
func (t TofuRunner) Plan(ctx context.Context, stage, planFile string) ([]byte, error) {
	return t.PlanWith(ctx, stage, planFile, t.Vars[stage])
}

// PlanWith plans a stage with the given variables into planFile and returns
// `tofu show -json` of the plan.
func (t TofuRunner) PlanWith(ctx context.Context, stage, planFile string, vars map[string]any) ([]byte, error) {
	return t.PlanTargets(ctx, stage, planFile, vars, nil, nil)
}

// PlanTargets plans only the given targets (all when empty), with extra
// environment for ephemeral variables, which are never written to the plan.
func (t TofuRunner) PlanTargets(ctx context.Context, stage, planFile string, vars map[string]any, targets, extraEnv []string) ([]byte, error) {
	module := Modules[stage]
	src := filepath.Join(t.ModulesDir, module)
	tf, _ := filepath.Glob(filepath.Join(src, "*.tf"))
	if module == "" || len(tf) == 0 {
		return []byte(noTofuChanges), nil
	}
	dir, env := src, t.env(stage, planFile)
	planArgs := []string{"plan", "-input=false", "-no-color", "-out=" + planFile}
	for _, target := range targets {
		planArgs = append(planArgs, "-target="+target)
	}
	if len(vars) > 0 {
		varFile := planFile + ".tfvars.json"
		data, err := json.Marshal(vars)
		if err != nil {
			return nil, err
		}
		if err := WriteFileAtomic(varFile, data, 0o600); err != nil {
			return nil, err
		}
		planArgs = append(planArgs, "-var-file="+varFile)
	}
	if t.Kubeconfig == "" {
		work := filepath.Join(filepath.Dir(planFile), "fresh-"+stage)
		if err := copyModule(t.ModulesDir, work); err != nil {
			return nil, err
		}
		dir = filepath.Join(work, module)
		override := fmt.Sprintf("terraform {\n  backend \"local\" {\n    path = %q\n  }\n}\n", filepath.Join(work, "fresh.tfstate"))
		if err := os.WriteFile(filepath.Join(dir, freshBackendOverride), []byte(override), 0o600); err != nil {
			return nil, err
		}
		env[len(env)-1] = "TF_DATA_DIR=" + filepath.Join(work, ".terraform")
		planArgs = append(planArgs, "-lock=false", "-refresh=false")
	}
	if _, err := t.run(ctx, dir, env, "init", "-input=false", "-no-color", "-reconfigure"); err != nil {
		return nil, err
	}
	if _, err := t.run(ctx, dir, append(env, extraEnv...), planArgs...); err != nil {
		return nil, err
	}
	return t.run(ctx, dir, env, "show", "-json", planFile)
}

// Apply applies a plan file written by PlanWith for the same stage. It needs
// the cluster: the state is written by the kubernetes backend.
func (t TofuRunner) Apply(ctx context.Context, stage, planFile string) error {
	return t.ApplyEnv(ctx, stage, planFile, nil)
}

// ApplyEnv applies a plan file with extra environment (the ephemeral
// variables of the plan, which must be given again).
func (t TofuRunner) ApplyEnv(ctx context.Context, stage, planFile string, extraEnv []string) error {
	module := Modules[stage]
	if module == "" {
		return fmt.Errorf("opentofu stage %s is not part of this release", stage)
	}
	if t.Kubeconfig == "" {
		return fmt.Errorf("opentofu apply of %s needs the cluster credential", stage)
	}
	out, err := t.runOutput(ctx, filepath.Join(t.ModulesDir, module), append(t.env(stage, planFile), extraEnv...),
		"apply", "-input=false", "-no-color", "-auto-approve", planFile)
	if err != nil {
		return &TofuApplyError{Completed: completedResources(out), Err: err}
	}
	return nil
}

// TofuApplyError is a failed OpenTofu apply, with the resources it
// completed before it stopped.
type TofuApplyError struct {
	// Completed are the addresses of the resources whose creation, change
	// or deletion completed, in OpenTofu's order.
	Completed []string
	Err       error
}

func (e *TofuApplyError) Error() string { return e.Err.Error() }

// Unwrap returns the cause.
func (e *TofuApplyError) Unwrap() error { return e.Err }

// completedResources reads the addresses of the completed resources from
// OpenTofu's apply output ("<address>: Creation complete after ...").
func completedResources(out string) []string {
	var done []string
	for _, l := range strings.Split(out, "\n") {
		addr, rest, ok := strings.Cut(strings.TrimSpace(l), ": ")
		if !ok {
			continue
		}
		for _, p := range []string{"Creation complete", "Modifications complete", "Destruction complete"} {
			if strings.HasPrefix(rest, p) && !slices.Contains(done, addr) {
				done = append(done, addr)
			}
		}
	}
	return done
}

// env is the environment of every OpenTofu command of a stage: the run's
// credential and a data directory next to the plan file.
func (t TofuRunner) env(stage, planFile string) []string {
	return []string{
		"TF_IN_AUTOMATION=1",
		"KUBE_CONFIG_PATH=" + t.Kubeconfig,
		"TF_DATA_DIR=" + filepath.Join(filepath.Dir(planFile), "tofu-data-"+stage),
	}
}

func (t TofuRunner) run(ctx context.Context, dir string, env []string, args ...string) ([]byte, error) {
	out, err := t.runOutput(ctx, dir, env, args...)
	if err != nil {
		return nil, err
	}
	return []byte(out), nil
}

// runOutput runs OpenTofu and returns its standard output, also when it
// fails.
func (t TofuRunner) runOutput(ctx context.Context, dir string, env []string, args ...string) (string, error) {
	bin := t.Binary
	if bin == "" {
		bin = "tofu"
	}
	cmd := exec.CommandContext(ctx, bin, append([]string{"-chdir=" + dir}, args...)...) //nolint:gosec // fixed binary and arguments built here
	cmd.Env = append(os.Environ(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("tofu %s: %w: %s", args[0], err, tofuErrors(stderr.String()))
	}
	return stdout.String(), nil
}

// tofuErrors returns OpenTofu's error summaries ("Error: ..." lines with the
// line that follows each), or the last line of the output.
func tofuErrors(out string) string {
	lines := strings.Split(out, "\n")
	var errs []string
	for i := 0; i < len(lines) && len(errs) < 3; i++ {
		summary, ok := strings.CutPrefix(diagLine(lines[i]), "Error: ")
		if !ok {
			continue
		}
		// The diagnostic's body runs to its closing mark or the next error:
		// "with <resource>," and the source lines, then the detail.
		var resource string
		var detail []string
		for i+1 < len(lines) {
			raw := lines[i+1]
			l := diagLine(raw)
			if strings.HasPrefix(strings.TrimSpace(raw), "╵") || strings.HasPrefix(l, "Error: ") {
				break
			}
			i++
			switch {
			case l == "":
			case strings.HasPrefix(l, "with ") && resource == "" && len(detail) == 0:
				resource = strings.TrimSuffix(strings.TrimPrefix(l, "with "), ",")
			case strings.HasPrefix(l, "on ") && strings.Contains(l, " line ") && len(detail) == 0:
			case sourceLine.MatchString(l) && len(detail) == 0:
			default:
				detail = append(detail, l)
			}
		}
		msg := summary
		if resource != "" {
			msg += " (" + resource + ")"
		}
		if len(detail) > 0 {
			msg += ": " + strings.Join(detail, " ")
		}
		errs = append(errs, "Error: "+msg)
	}
	if len(errs) == 0 {
		return lastLine(out)
	}
	return strings.Join(errs, "; ")
}

// sourceLine is a quoted source line of a diagnostic ("89: resource ...").
var sourceLine = regexp.MustCompile(`^[0-9]+: `)

// diagLine strips a diagnostic line's frame and indentation.
func diagLine(l string) string {
	return strings.TrimSpace(strings.TrimLeft(l, "│╷╵ "))
}

// copyModule copies an OpenTofu module tree into a new directory.
func copyModule(src, dst string) error {
	if _, err := os.Stat(dst); err == nil {
		return fmt.Errorf("module copy %s already exists", dst)
	}
	return os.CopyFS(dst, os.DirFS(src))
}
