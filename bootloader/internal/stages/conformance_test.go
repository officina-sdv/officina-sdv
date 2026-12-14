// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"os"
	"slices"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
	"helm.sh/helm/v4/pkg/chart/common"
	"helm.sh/helm/v4/pkg/chart/common/util"
	"helm.sh/helm/v4/pkg/chart/loader"
	"helm.sh/helm/v4/pkg/engine"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// Test labs get what only the conformance scenarios need; other labs get
// none of it. The value comes from the lab configuration.

func TestStage2InputsCarryConformance(t *testing.T) {
	tf, err := os.ReadFile("../../tofu/stage2-cluster-infra/variables.tf")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(tf), `variable "conformance_enabled"`) {
		t.Error("conformance_enabled is not a variable of the stage-2 module")
	}
	for _, enabled := range []bool{false, true} {
		cfg := labConfig()
		cfg.Conformance.Enabled = enabled
		v, err := stages.Stage2Inputs(cfg, repoLockFile(t), stages.ModuleFiles{ChartArchives: "/c", LocalPathManifest: "/m"}, "")
		if err != nil {
			t.Fatal(err)
		}
		if v["conformance_enabled"] != enabled {
			t.Errorf("enabled %v: stage-2 input conformance_enabled %v", enabled, v["conformance_enabled"])
		}
	}
}

func TestStage3InputsTakeConformanceFromTheConfiguration(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		cfg := labConfig()
		cfg.Conformance.Enabled = enabled
		v, err := stages.Stage3Inputs(cfg, repoLockFile(t), stages.Stage3Files{}, stages.Stage3Options{Signed: true})
		if err != nil {
			t.Fatal(err)
		}
		if v["conformance_enabled"] != enabled {
			t.Errorf("enabled %v: stage-3 input conformance_enabled %v", enabled, v["conformance_enabled"])
		}
	}
}

type listener struct {
	Name     string `yaml:"name"`
	Protocol string `yaml:"protocol"`
	Port     int    `yaml:"port"`
	Hostname string `yaml:"hostname"`
	TLS      struct {
		CertificateRefs []struct {
			Kind      string `yaml:"kind"`
			Name      string `yaml:"name"`
			Namespace string `yaml:"namespace"`
		} `yaml:"certificateRefs"`
	} `yaml:"tls"`
	AllowedRoutes struct {
		Namespaces struct {
			From     string `yaml:"from"`
			Selector struct {
				MatchLabels map[string]string `yaml:"matchLabels"`
			} `yaml:"selector"`
		} `yaml:"namespaces"`
	} `yaml:"allowedRoutes"`
}

// gatewayListeners renders the stage-2 gateway chart as the module does and
// returns the listeners of its Gateway.
func gatewayListeners(t *testing.T, enabled bool) []listener {
	t.Helper()
	ch, err := loader.Load("../../tofu/stage2-cluster-infra/charts/gateway")
	if err != nil {
		t.Fatal(err)
	}
	vals := map[string]any{
		"dnsZone": "lab.example", "ingressAddress": "192.0.2.10", "issuer": "officina-lab-ca",
		"gatewayName": "officina", "renewBeforePercentage": 33,
		"conformance": map[string]any{"enabled": enabled},
	}
	rv, err := util.ToRenderValues(ch, vals, common.ReleaseOptions{Name: "officina-gateway", Namespace: "officina-gateway", IsInstall: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := engine.Render(ch, rv)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(out))
	for n := range out {
		names = append(names, n)
	}
	sort.Strings(names)
	var listeners []listener
	gateways := 0
	for _, n := range names {
		dec := yaml.NewDecoder(strings.NewReader(out[n]))
		for {
			var doc struct {
				Kind string `yaml:"kind"`
				Spec struct {
					Listeners []listener `yaml:"listeners"`
				} `yaml:"spec"`
			}
			if err := dec.Decode(&doc); err != nil {
				break
			}
			if doc.Kind == "Gateway" {
				gateways++
				listeners = append(listeners, doc.Spec.Listeners...)
			}
		}
	}
	if gateways != 1 {
		t.Fatalf("enabled %v: %d Gateways rendered, want 1", enabled, gateways)
	}
	return listeners
}

func listenerNames(ls []listener) []string {
	var out []string
	for _, l := range ls {
		out = append(out, l.Name)
	}
	sort.Strings(out)
	return out
}

func TestGatewayListenerForTheRenewalScenarioOnlyOnTestLabs(t *testing.T) {
	if got := listenerNames(gatewayListeners(t, false)); !slices.Equal(got, []string{"http", "https"}) {
		t.Errorf("conformance disabled: listeners %v, want only http and https", got)
	}
	ls := gatewayListeners(t, true)
	if got := listenerNames(ls); !slices.Equal(got, []string{"conf-renewal", "http", "https"}) {
		t.Fatalf("conformance enabled: listeners %v, want conf-renewal, http and https", got)
	}
	for _, l := range ls {
		if l.Name != "conf-renewal" {
			continue
		}
		if l.Protocol != "HTTPS" || l.Port != 443 || l.Hostname != "conf-renewal.lab.example" {
			t.Errorf("listener conf-renewal: %s %d %q", l.Protocol, l.Port, l.Hostname)
		}
		refs := l.TLS.CertificateRefs
		if len(refs) != 1 || refs[0].Kind != "Secret" || refs[0].Name != "conf-renewal-tls" || refs[0].Namespace != "officina-conformance" {
			t.Errorf("listener conf-renewal certificate %+v, want Secret officina-conformance/conf-renewal-tls", refs)
		}
		ns := l.AllowedRoutes.Namespaces
		if ns.From != "Selector" || len(ns.Selector.MatchLabels) != 1 ||
			ns.Selector.MatchLabels["kubernetes.io/metadata.name"] != "officina-conformance" {
			t.Errorf("listener conf-renewal routes %+v, want only from officina-conformance", ns)
		}
	}
	gw, err := os.ReadFile("../../tofu/stage2-cluster-infra/gateway.tf")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gw), "var.conformance_enabled") {
		t.Error("gateway.tf does not pass conformance_enabled to the gateway chart")
	}
}

type clusterRoleFile struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Rules []struct {
		APIGroups []string `yaml:"apiGroups"`
		Resources []string `yaml:"resources"`
		Verbs     []string `yaml:"verbs"`
	} `yaml:"rules"`
}

func readClusterRole(t *testing.T, name string) (clusterRoleFile, map[string]bool) {
	t.Helper()
	data, err := os.ReadFile("../../tofu/stage3-foundation/values/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var cr clusterRoleFile
	if err := yaml.Unmarshal(data, &cr); err != nil {
		t.Fatal(err)
	}
	set := map[string]bool{}
	for _, r := range cr.Rules {
		for _, g := range r.APIGroups {
			for _, res := range r.Resources {
				set[g+"/"+res] = true
			}
		}
	}
	return cr, set
}

// The controller's conformance-only rules are a separate file that stage 3
// adds only on test labs.
func TestArgoCDConformanceRulesOnlyOnTestLabs(t *testing.T) {
	_, base := readClusterRole(t, "argocd-clusterrole.yaml")
	cr, extra := readClusterRole(t, "argocd-clusterrole-conformance.yaml")
	if cr.Kind != "ClusterRole" || cr.Metadata.Name != "officina-argocd-controller" {
		t.Errorf("conformance rules file: kind %q name %q", cr.Kind, cr.Metadata.Name)
	}
	for _, r := range []string{"cert-manager.io/clusterissuers", "gateway.networking.k8s.io/referencegrants"} {
		if base[r] {
			t.Errorf("the base ClusterRole grants %s, which only test labs need", r)
		}
		if !extra[r] {
			t.Errorf("the conformance rules lack %s", r)
		}
	}
	for r := range extra {
		if base[r] {
			t.Errorf("%s is in both the base and the conformance rules", r)
		}
	}
	tf, err := os.ReadFile("../../tofu/stage3-foundation/argocd.tf")
	if err != nil {
		t.Fatal(err)
	}
	s := string(tf)
	if !strings.Contains(s, "argocd-clusterrole-conformance.yaml") || !strings.Contains(s, "var.conformance_enabled ?") {
		t.Error("argocd.tf does not add the conformance rules on condition of conformance_enabled")
	}
}
