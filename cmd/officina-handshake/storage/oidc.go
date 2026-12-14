// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/summary"
)

// issuerHost is the issuer URL without its scheme, as IAM condition keys and
// provider ARNs name it.
func issuerHost(issuer string) string {
	h := strings.TrimPrefix(strings.TrimPrefix(issuer, "https://"), "http://")
	return strings.TrimSuffix(h, "/")
}

// ensureOIDCProvider registers the Kubernetes service-account issuer with the
// STS audience once.
func ensureOIDCProvider(ctx context.Context, cfg Config, rgw RGW, _ Store, res *Result) error {
	ps, err := rgw.ListOIDCProviders(ctx)
	if err != nil {
		return fmt.Errorf("list OIDC providers: %w", err)
	}
	for _, p := range ps {
		if issuerHost(p.URL) == issuerHost(cfg.IssuerURL) {
			if !slices.Contains(p.ClientIDs, Audience) {
				return fmt.Errorf("OIDC provider %s exists without the client %s", p.URL, Audience)
			}
			return nil
		}
	}
	p := OIDCProvider{URL: cfg.IssuerURL, ClientIDs: []string{Audience}, Thumbprints: cfg.IssuerThumbprints}
	if err := rgw.CreateOIDCProvider(ctx, p); err != nil {
		return fmt.Errorf("create OIDC provider %s: %w", cfg.IssuerURL, err)
	}
	res.add(summary.Provider, issuerHost(cfg.IssuerURL), summary.Created)
	return nil
}
