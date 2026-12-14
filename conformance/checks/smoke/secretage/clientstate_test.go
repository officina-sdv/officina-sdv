// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package secretage

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// fakeClients is the identity provider's client state of realm officina.
type fakeClients map[string]time.Time

func (f fakeClients) RotatedSecretExpiry(_ context.Context, clientID string) (time.Time, error) {
	exp, ok := f[clientID]
	if !ok {
		return time.Time{}, errors.New("no client " + clientID)
	}
	return exp, nil
}

// The client secrets of realm officina (kv/officina/sso/<client>) are read
// with the runner's view on clients. The handshake's own client lives in the
// master realm, which uses the same 24-hour rotation policy and which
// nothing the check holds may read: its grace part is not applicable, with
// that reason. Any other entry outside realm officina stays unavailable.
func TestLabSourceReadsTheClientSecretState(t *testing.T) {
	exp := now.Add(20 * time.Hour)
	s := &LabSource{Clients: fakeClients{"harbor": exp, "openbao": {}}, Clock: func() time.Time { return now }}
	ctx := context.Background()
	cs, err := s.ClientSecret(ctx, Entry{Name: "sso-harbor", Path: "kv/officina/sso/harbor", Rotation: "keycloak-grace"})
	if err != nil || !cs.RotatedSecretExpiry.Equal(exp) {
		t.Errorf("sso-harbor: %+v %v, want the rotated secret's expiry %v", cs, err, exp)
	}
	cs, err = s.ClientSecret(ctx, Entry{Name: "sso-openbao", Path: "kv/officina/sso/openbao", Rotation: "keycloak-grace"})
	if err != nil || !cs.RotatedSecretExpiry.IsZero() {
		t.Errorf("sso-openbao: %+v %v, want no rotated secret", cs, err)
	}
	_, err = s.ClientSecret(ctx, Entry{Name: "keycloak-handshake-client", Path: "kv/officina/keycloak/handshake-client", Rotation: "keycloak-grace"})
	if !errors.Is(err, ErrNotApplicable) || errors.Is(err, ErrUnavailable) ||
		!strings.Contains(err.Error(), "master realm uses the same 24-hour rotation policy") || !strings.Contains(err.Error(), "nothing the check holds may read it") {
		t.Errorf("master-realm client: %v, want not applicable with the reason", err)
	}
	_, err = s.ClientSecret(ctx, Entry{Name: "other-grace", Path: "kv/officina/other/client", Rotation: "keycloak-grace"})
	if !errors.Is(err, ErrUnavailable) {
		t.Errorf("another entry outside realm officina: %v, want unavailable", err)
	}

	// Without the runner's credentials (no conformance), unavailable.
	s = &LabSource{ClientsErr: labkit.ErrNeedsConformance, Clock: func() time.Time { return now }}
	if _, err := s.ClientSecret(ctx, Entry{Name: "sso-harbor", Path: "kv/officina/sso/harbor"}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("without conformance: %v", err)
	}
}
