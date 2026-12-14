// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"os"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// An add-on value may name the lab's DNS zone as {lab.dnsZone}: the cluster
// resolver answers <tool>.<zone> with the tool's in-cluster Service, so that
// in-cluster clients do not go through the gateway. Without a zone such a
// value is refused rather than rendered with an empty zone.
func TestAddonValuesNameTheLabZone(t *testing.T) {
	addons, err := stages.RenderAddons(addonOptions(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	var corefile string
	for _, a := range addons {
		if a.Name == "coredns" {
			corefile = string(a.Manifest)
		}
	}
	const want = "rewrite name exact harbor.lab1.example.org. officina-harbor-core.harbor.svc.cluster.local. answer auto"
	if !strings.Contains(corefile, want) || strings.Contains(corefile, "{lab.dnsZone}") {
		t.Errorf("CoreDNS manifest lacks %q:\n%s", want, corefile)
	}

	noZone := addonOptions(t, "")
	noZone.Zone = ""
	if _, err := stages.RenderAddons(noZone); err == nil || !strings.Contains(err.Error(), "{lab.dnsZone}") {
		t.Errorf("a zone placeholder without a zone: %v, want a refusal naming it", err)
	}
}

// The product's cluster resolver answers harbor.<zone> with Harbor core's
// in-cluster Service, which serves TLS with a lab-CA certificate for that
// name, and keeps the chart's own plugins.
func TestClusterResolverAnswersTheHarborNameInCluster(t *testing.T) {
	data, err := os.ReadFile("../../addons/coredns/values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	for _, want := range []string{
		"name exact harbor.{lab.dnsZone}. officina-harbor-core.harbor.svc.cluster.local. answer auto",
		"name: kubernetes", "name: forward", "name: cache", "name: health", "name: ready", "name: loop",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("bootloader/addons/coredns/values.yaml lacks %q", want)
		}
	}
}
