// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package mirror_test

import (
	"slices"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/mirror"
)

// TestHarborAllowlistSkipsTheDeployerBeforeItsPin: the deployer image is never
// mirrored into the lab registry, so an exception that names only it is never
// rendered into Harbor's per-CVE allowlist, also before the lock pins it.
func TestHarborAllowlistSkipsTheDeployerBeforeItsPin(t *testing.T) {
	l, err := lock.Load("../../../charts/officina-sdv/components.lock.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, pinned := l.Component("officina-bootloader"); pinned {
		t.Skip("the lock pins officina-bootloader; TestHarborAllowlistSkipsTestOnlyEntries covers that case")
	}
	exc, err := lock.ParseVulnerabilityExceptions([]byte(`apiVersion: platform.officina-sdv.github.io/v1alpha1
kind: VulnerabilityExceptions
exceptions:
  - vulnerability: CVE-2026-60002
    components: [officina-bootloader]
    reason: OpenSSH client of the deployer image, which the lab never runs.
    expires: "2026-12-31"
    approver: Officina SDV maintainers
  - vulnerability: CVE-2026-10002
    components: [harbor-core]
    reason: The affected code path is not reachable in the lab.
    expires: "2026-12-31"
    approver: Officina SDV maintainers
`))
	if err != nil {
		t.Fatal(err)
	}
	got := mirror.HarborAllowlist(exc, l, today)
	if !slices.Equal(got, []string{"CVE-2026-10002"}) {
		t.Errorf("allowlist %v, want only CVE-2026-10002", got)
	}
}
