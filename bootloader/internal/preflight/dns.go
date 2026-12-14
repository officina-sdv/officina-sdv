// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package preflight

import (
	"context"
	"net/netip"
	"slices"
	"strings"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/config"
)

// HostLabels are the external host names of the platform below the lab's DNS
// zone. wildcardProbe stands for any other name under the wildcard record.
var HostLabels = []string{"api", "argocd", "bao", "harbor", "keycloak", "s3", "workflows"}

const wildcardProbe = "officina-wildcard-probe"

// checkDNS checks that every platform host name, and an arbitrary name under
// the wildcard, resolves to the ingress address, and names those that do not.
func checkDNS(ctx context.Context, r Resolver, cfg *config.Config) *check {
	c := newCheck(NameDNS)
	want, err := netip.ParseAddr(cfg.Ingress.Address)
	if err != nil {
		c.fail("", "ingress.address is not an IP address")
		return c
	}
	var bad []string
	labels := append(slices.Clone(HostLabels), wildcardProbe)
	for _, l := range labels {
		name := l + "." + cfg.Lab.DNSZone
		addrs, err := r.LookupHost(ctx, name)
		if err != nil {
			bad = append(bad, name)
			c.fail("", name+" does not resolve; *."+cfg.Lab.DNSZone+" must resolve to "+want.String())
			continue
		}
		if !resolvesTo(addrs, want) {
			bad = append(bad, name)
			c.fail("", name+" resolves to "+strings.Join(addrs, ", ")+", not to the ingress address "+want.String())
		}
	}
	c.details["checked"] = len(labels)
	if len(bad) > 0 {
		c.details["notResolving"] = bad
	}
	return c
}

// resolvesTo reports whether every resolved address is the ingress address.
func resolvesTo(addrs []string, want netip.Addr) bool {
	if len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		got, err := netip.ParseAddr(a)
		if err != nil || got.Unmap() != want.Unmap() {
			return false
		}
	}
	return true
}
