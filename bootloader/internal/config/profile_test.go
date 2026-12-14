// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
)

// profilesDir is the profile directory of this revision of the repository,
// the one the deployer image carries.
const profilesDir = "../../../charts/officina-sdv/profiles"

func load(t *testing.T, name string) *config.Config {
	t.Helper()
	cfg, err := config.Load(readFile(t, filepath.Join(testdata, "valid", name)), defaults)
	if err != nil {
		t.Fatalf("%s refused: %v", name, err)
	}
	return cfg
}

func TestProfileDefaultsToMinimum(t *testing.T) {
	cfg := load(t, "lab.yaml")
	if cfg.Profile != config.ProfileMinimum || config.DefaultProfile != "minimum" {
		t.Errorf("profile %q (default %q), want minimum", cfg.Profile, config.DefaultProfile)
	}
	if cfg.Target() != config.TargetServers || cfg.ExistingCluster != nil {
		t.Errorf("target %q existingCluster %+v, want servers and none", cfg.Target(), cfg.ExistingCluster)
	}
}

func TestProfileAndTargetAreRead(t *testing.T) {
	if got := load(t, "lab-small.yaml"); got.Profile != "small" || got.Target() != "servers" || !got.Conformance.Enabled {
		t.Errorf("lab-small: profile %q target %q conformance %v", got.Profile, got.Target(), got.Conformance.Enabled)
	}
	if got := load(t, "lab-reference.yaml"); got.Profile != "reference" || got.Target() != "servers" {
		t.Errorf("lab-reference: profile %q target %q", got.Profile, got.Target())
	}
	cfg := load(t, "lab-existing-cluster.yaml")
	if cfg.Profile != "small" || cfg.Target() != config.TargetKind || config.TargetKind != "kind" {
		t.Fatalf("lab-existing-cluster: profile %q target %q", cfg.Profile, cfg.Target())
	}
	ec := cfg.ExistingCluster
	if ec == nil || ec.Kubeconfig.Path != "/run/secrets/officina/kubeconfig" || len(ec.CephDevices) != 3 {
		t.Fatalf("existingCluster %+v", ec)
	}
	want := []config.CephDevice{
		{Node: "officina-lab0-control-plane", Device: "/dev/loop20"},
		{Node: "officina-lab0-worker", Device: "/dev/loop21"},
		{Node: "officina-lab0-worker2", Device: "/dev/loop22"},
	}
	if !reflect.DeepEqual(ec.CephDevices, want) {
		t.Errorf("cephDevices %+v, want %+v", ec.CephDevices, want)
	}
	if len(cfg.Servers) != 0 || cfg.Access.User != "" {
		t.Errorf("an existing cluster has no servers and no access: %+v %+v", cfg.Servers, cfg.Access)
	}
}

func TestSmallProfileNeedsConformance(t *testing.T) {
	for _, name := range []string{"small-without-conformance", "small-conformance-false"} {
		_, err := config.Load(readFile(t, filepath.Join(testdata, "invalid", name+".yaml")), defaults)
		var ve *config.ValidationError
		if !errors.As(err, &ve) || ve.ExitCode() != 2 {
			t.Fatalf("%s: %v, want exit 2", name, err)
		}
		const msg = "profile: the small profile is allowed only on test labs; set conformance.enabled: true"
		if len(ve.Errors) != 1 || ve.Errors[0].String() != msg {
			t.Errorf("%s: errors %v, want exactly %q", name, ve.Errors, msg)
		}
	}
}

func TestMergeValues(t *testing.T) {
	base := map[string]any{
		"a": map[string]any{"x": 1, "y": map[string]any{"z": "base"}, "list": []any{1, 2, 3}},
		"b": "keep",
	}
	overlay := map[string]any{
		"a": map[string]any{"y": map[string]any{"z": "over"}, "list": []any{9}, "new": true},
		"c": 3,
	}
	got := config.MergeValues(base, overlay)
	want := map[string]any{
		"a": map[string]any{"x": 1, "y": map[string]any{"z": "over"}, "list": []any{9}, "new": true},
		"b": "keep",
		"c": 3,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("merge %v, want %v (maps merge, scalars and lists replace)", got, want)
	}
	// Neither input is changed.
	if base["a"].(map[string]any)["y"].(map[string]any)["z"] != "base" || len(base["a"].(map[string]any)["list"].([]any)) != 3 {
		t.Errorf("base changed: %v", base)
	}
	if _, ok := base["c"]; ok {
		t.Errorf("base changed: %v", base)
	}
	// A map replaces a scalar and the other way round.
	got = config.MergeValues(map[string]any{"k": "s", "m": map[string]any{"a": 1}}, map[string]any{"k": map[string]any{"a": 1}, "m": "s"})
	if !reflect.DeepEqual(got, map[string]any{"k": map[string]any{"a": 1}, "m": "s"}) {
		t.Errorf("merge of a map and a scalar: %v", got)
	}
}

func readValues(t *testing.T, p string) map[string]any {
	t.Helper()
	var v map[string]any
	if err := yaml.Unmarshal(readFile(t, p), &v); err != nil {
		t.Fatal(err)
	}
	if v == nil {
		v = map[string]any{}
	}
	return v
}

func TestMinimumProfileIsTheDefaults(t *testing.T) {
	p, err := config.LoadProfile(profilesDir, "minimum")
	if err != nil {
		t.Fatal(err)
	}
	defaultsFile := readValues(t, filepath.Join(profilesDir, "defaults.yaml"))
	if !reflect.DeepEqual(p.Values, defaultsFile) {
		t.Errorf("minimum values %v, want exactly defaults.yaml %v", p.Values, defaultsFile)
	}
	if len(readValues(t, filepath.Join(profilesDir, "minimum.yaml"))) != 0 {
		t.Error("minimum.yaml holds a value")
	}
	want := config.PreflightMinimums{Cores: 16, MinMemoryGiB: 62, OSPartitionGiB: 100, OfficinaDataGiB: 300, OfficinaCephGiB: 500,
		NonNVMe: config.LimitWarn, LinkBelow10GbE: config.LimitWarn}
	if p.Name != "minimum" || p.Preflight != want {
		t.Errorf("minimum %q preflight %+v, want %+v", p.Name, p.Preflight, want)
	}
	if len(p.Components) != 0 {
		t.Errorf("minimum components %v, want none (the chart and module defaults apply)", p.Components)
	}
	if !reflect.DeepEqual(p.NotApplicable, []config.NotApplicable{{Name: "conf.test-lab", Reason: "profile"}}) {
		t.Errorf("minimum notApplicable %+v, want only conf.test-lab", p.NotApplicable)
	}
}

func TestSmallProfileOverlaysTheDefaults(t *testing.T) {
	p, err := config.LoadProfile(profilesDir, "small")
	if err != nil {
		t.Fatal(err)
	}
	want := config.PreflightMinimums{Cores: 8, MinMemoryGiB: 15, OSPartitionGiB: 50, OfficinaDataGiB: 70, OfficinaCephGiB: 100,
		NonNVMe: config.LimitWarn, LinkBelow10GbE: config.LimitIgnore}
	if p.Preflight != want {
		t.Errorf("small preflight %+v, want %+v (nonNvme from the defaults)", p.Preflight, want)
	}
	// The list of the profile replaces the default list as a whole, so the
	// test-lab scenario applies on the small profile.
	wantNA := []config.NotApplicable{
		{Name: "conf.install-time", Reason: "profile"},
		{Name: "conf.ceph-node-loss", Reason: "profile"},
		{Name: "smoke.install-duration", Part: "limit", Reason: "profile"},
	}
	var got []config.NotApplicable
	for _, n := range p.NotApplicable {
		got = append(got, config.NotApplicable{Name: n.Name, Part: n.Part, Reason: n.Reason})
	}
	if !reflect.DeepEqual(got, wantNA) {
		t.Errorf("small notApplicable %+v, want %+v", got, wantNA)
	}
	if len(p.Components) == 0 {
		t.Error("small has no component values")
	}
	small := readValues(t, filepath.Join(profilesDir, "small.yaml"))
	if !reflect.DeepEqual(p.Components, small["components"]) {
		t.Errorf("small components %v, want those of small.yaml", p.Components)
	}
}

func TestReferenceProfileOverlaysOnlyPreflight(t *testing.T) {
	p, err := config.LoadProfile(profilesDir, "reference")
	if err != nil {
		t.Fatal(err)
	}
	want := config.PreflightMinimums{Cores: 32, MinMemoryGiB: 125, OSPartitionGiB: 180, OfficinaDataGiB: 550, OfficinaCephGiB: 1100,
		NonNVMe: config.LimitBlock, LinkBelow10GbE: config.LimitBlock}
	if p.Preflight != want {
		t.Errorf("reference preflight %+v, want %+v", p.Preflight, want)
	}
	ref := readValues(t, filepath.Join(profilesDir, "reference.yaml"))
	if len(ref) != 1 || ref["preflight"] == nil {
		t.Errorf("reference.yaml holds %v, want only preflight", ref)
	}
	if len(p.NotApplicable) != 1 || p.NotApplicable[0].Name != "conf.test-lab" {
		t.Errorf("reference notApplicable %+v, want the default list", p.NotApplicable)
	}
}

func copyProfiles(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, f := range []string{"defaults.yaml", "minimum.yaml", "small.yaml", "reference.yaml"} {
		if err := os.WriteFile(filepath.Join(dir, f), readFile(t, filepath.Join(profilesDir, f)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestProfileFileErrorsNameTheFile(t *testing.T) {
	cases := map[string]struct {
		prepare func(dir string) error
		profile string
		names   string
	}{
		"profile file missing": {func(d string) error { return os.Remove(filepath.Join(d, "small.yaml")) }, "small", "small.yaml"},
		"defaults missing":     {func(d string) error { return os.Remove(filepath.Join(d, "defaults.yaml")) }, "minimum", "defaults.yaml"},
		"profile malformed": {func(d string) error {
			return os.WriteFile(filepath.Join(d, "reference.yaml"), []byte("preflight: [unclosed\n"), 0o600)
		}, "reference", "reference.yaml"},
		"defaults malformed": {func(d string) error {
			return os.WriteFile(filepath.Join(d, "defaults.yaml"), []byte("preflight:\n  cores: many\n"), 0o600)
		}, "small", "defaults.yaml"},
		"unknown profile": {func(string) error { return nil }, "large", "large"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := copyProfiles(t)
			if err := c.prepare(dir); err != nil {
				t.Fatal(err)
			}
			_, err := config.LoadProfile(dir, c.profile)
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), c.names) {
				t.Errorf("error %q does not name %s", err, c.names)
			}
		})
	}
}

// The profile of a configuration selects its effective values.
func TestEffectiveProfileOfAConfiguration(t *testing.T) {
	p, err := config.LoadProfile(profilesDir, load(t, "lab-existing-cluster.yaml").Profile)
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "small" || p.Preflight.Cores != 8 {
		t.Errorf("effective profile %q cores %d, want small with 8", p.Name, p.Preflight.Cores)
	}
}
