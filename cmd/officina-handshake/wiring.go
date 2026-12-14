// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/alerts"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/harbor"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/harborapi"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/keycloak"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/kube"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/summary"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/kv"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/rgw"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/rotation"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/sso"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

// deps are the clients of one job run.
type deps struct {
	flags sharedFlags
	jwt   string
	store *kv.Client
	kube  *kube.Client
	lab   *http.Client
	log   io.Writer
}

// connect logs in to the secret store with the service-account token and
// prepares the Kubernetes client.
func connect(ctx context.Context, f sharedFlags, log io.Writer) (*deps, error) {
	jwt, err := readTrimmed(f.tokenFile)
	if err != nil {
		return nil, fmt.Errorf("service-account token: %w", err)
	}
	lab, err := httpClient(f.openbaoCA)
	if err != nil {
		return nil, err
	}
	store := &kv.Client{Addr: f.openbaoAddr, HTTP: lab}
	if err := store.Login(ctx, f.openbaoRole, jwt); err != nil {
		return nil, err
	}
	cluster, err := httpClient(f.clusterCA)
	if err != nil {
		return nil, err
	}
	return &deps{flags: f, jwt: jwt, store: store, lab: lab, log: log,
		kube: &kube.Client{APIServer: f.apiServer, Token: jwt, HTTP: cluster}}, nil
}

func (d *deps) keycloak() keycloak.Connector {
	return keycloak.Connector{BaseURL: d.flags.keycloak(), HTTP: d.lab}
}

func (d *deps) harbor() harborapi.Connector {
	return harborapi.Connector{BaseURL: d.flags.harbor(), HTTP: d.lab}
}

func (d *deps) harborConfig() (harbor.Config, error) {
	cfg := harbor.Config{Zone: d.flags.zone, Log: d.log, AuditEndpoint: d.flags.auditEndpoint}
	if d.flags.identities == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(d.flags.identities)
	if err != nil {
		return cfg, fmt.Errorf("CI identities: %w", err)
	}
	var ids []struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
		Projects  []struct {
			Project string `json:"project"`
			Access  string `json:"access"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(data, &ids); err != nil {
		return cfg, fmt.Errorf("CI identities %s: %w", d.flags.identities, err)
	}
	for _, id := range ids {
		h := harbor.Identity{Name: id.Name, Namespace: id.Namespace}
		for _, p := range id.Projects {
			h.Projects = append(h.Projects, harbor.ProjectAccess{Project: p.Project, Access: p.Access})
		}
		cfg.Identities = append(cfg.Identities, h)
	}
	return cfg, nil
}

// ssoStore maps the secret store client's create-only refusal to the sso
// job's.
type ssoStore struct{ *kv.Client }

func (s ssoStore) Create(ctx context.Context, path string, sec storage.Secret) error {
	if err := s.Client.Create(ctx, path, sec); errors.Is(err, kv.ErrExists) {
		return sso.ErrExists
	} else if err != nil {
		return err
	}
	return nil
}

// ssoConfig reads the operator's temporary administrator, which exists
// only until the first run deleted it.
func (d *deps) ssoConfig(ctx context.Context) (sso.Config, error) {
	cfg := sso.Config{Zone: d.flags.zone, AdminEmail: d.flags.adminEmail, AdminName: d.flags.adminName,
		Conformance: d.flags.conformance, Secrets: d.kube, Log: d.log}
	if ns, name, ok := strings.Cut(d.flags.tempAdmin, "/"); ok && ns != "" && name != "" {
		data, err := d.kube.Secret(ctx, ns, name)
		if err != nil {
			return cfg, err
		}
		cfg.TempAdminUser, cfg.TempAdminPassword = data["username"], data["password"]
	}
	return cfg, nil
}

func ssoJob(ctx context.Context, f sharedFlags, _ []string, stdout io.Writer) (*summary.Summary, error) {
	d, err := connect(ctx, f, stdout)
	if err != nil {
		return nil, err
	}
	if f.adminEmail == "" {
		return nil, errors.New("missing --admin-email")
	}
	// The Argo Workflows SSO account of the secret rotation and the
	// rotation's workflow executor need their token Secrets, which the chart
	// cannot render (Argo CD manages no Secrets).
	s := none()
	for _, account := range tokenAccounts {
		created, err := d.kube.EnsureServiceAccountToken(ctx, handoverNamespace, account)
		if err != nil {
			return s, fmt.Errorf("token Secret of %s: %w", account, err)
		}
		if created {
			s.Add(summary.Secret, handoverNamespace+"/"+account+".service-account-token", summary.Created)
		}
	}
	cfg, err := d.ssoConfig(ctx)
	if err != nil {
		return s, err
	}
	res, err := sso.Run(ctx, cfg, d.keycloak(), ssoStore{d.store})
	s.Merge(&res.Summary)
	return s, err
}

func rotateKeycloakBreakGlassJob(ctx context.Context, f sharedFlags, _ []string, stdout io.Writer) (*summary.Summary, error) {
	d, err := connect(ctx, f, stdout)
	if err != nil {
		return nil, err
	}
	res, err := sso.RotateBreakGlass(ctx, sso.Config{Zone: f.zone, Log: stdout}, d.keycloak(), ssoStore{d.store})
	if err != nil {
		return &res.Summary, err
	}
	return &res.Summary, d.markRotated(ctx, alerts.KeycloakBreakGlass, stdout)
}

// breakGlassIssueJob sets a fresh break-glass password and hands it over
// only through the one-time Secret named by --handover-secret, which the
// deployer reads and deletes; standard output names the Secret, never the
// value.
func breakGlassIssueJob(ctx context.Context, f sharedFlags, _ []string, stdout io.Writer) (*summary.Summary, error) {
	if f.handoverSecret == "" {
		return nil, errors.New("missing --handover-secret, the one-time Secret the deployer reads the password from")
	}
	d, err := connect(ctx, f, io.Discard)
	if err != nil {
		return nil, err
	}
	issue := func(w io.Writer) error {
		if f.account == "harbor" {
			cfg, err := d.harborConfig()
			if err != nil {
				return err
			}
			cfg.Log = io.Discard
			return harbor.IssueAdmin(ctx, cfg, d.harbor(), d.store, w)
		}
		return sso.IssueBreakGlass(ctx, sso.Config{Zone: f.zone}, d.keycloak(), ssoStore{d.store}, w)
	}
	if err := handOverSecret(ctx, d.kube, f.handoverSecret, stdout, issue); err != nil {
		return nil, err
	}
	issued := one(summary.Account, accountOf[f.account].path, summary.Rotated)
	// The login that follows within the hour is the expected use.
	if err := d.markIssued(ctx, accountOf[f.account].path, time.Now()); err != nil {
		return issued, err
	}
	return issued, nil
}

// markRotated records a break-glass password's rotation on the account's
// pending alerts.
func (d *deps) markRotated(ctx context.Context, account string, stdout io.Writer) error {
	n, err := alerts.MarkRotated(ctx, d.alertStore(), account, time.Now())
	if n > 0 {
		fmt.Fprintf(stdout, "%d break-glass alert(s) of %s marked rotated\n", n, account)
	}
	return err
}

func changed(err error) int {
	if err != nil {
		return 0
	}
	return 1
}

func harborJob(ctx context.Context, f sharedFlags, _ []string, stdout io.Writer) (*summary.Summary, error) {
	d, err := connect(ctx, f, stdout)
	if err != nil {
		return nil, err
	}
	cfg, err := d.harborConfig()
	if err != nil {
		return nil, err
	}
	res, err := harbor.Run(ctx, cfg, d.harbor(), d.store)
	return &res.Summary, err
}

func rotateHarborAdminJob(ctx context.Context, f sharedFlags, _ []string, stdout io.Writer) (*summary.Summary, error) {
	d, err := connect(ctx, f, stdout)
	if err != nil {
		return nil, err
	}
	res, err := harbor.RotateAdmin(ctx, harbor.Config{Zone: f.zone, Log: stdout}, d.harbor(), d.store)
	if err != nil {
		return &res.Summary, err
	}
	return &res.Summary, d.markRotated(ctx, alerts.HarborAdmin, stdout)
}

func rotateRobotsJob(ctx context.Context, f sharedFlags, _ []string, stdout io.Writer) (*summary.Summary, error) {
	d, err := connect(ctx, f, stdout)
	if err != nil {
		return nil, err
	}
	cfg, err := d.harborConfig()
	if err != nil {
		return nil, err
	}
	res, err := harbor.RotateRobots(ctx, cfg, d.harbor(), d.store)
	return &res.Summary, err
}

// rgwClient is the S3 store's administration client with the key from
// --rgw-credentials.
func (d *deps) rgwClient(ctx context.Context) (*rgw.Client, error) {
	access, secret, err := rgwCredentials(ctx, storageFlags{rgwCredentials: d.flags.rgwCredentials, apiServer: d.flags.apiServer,
		issuerCA: d.flags.clusterCA}, d.jwt)
	if err != nil {
		return nil, err
	}
	return &rgw.Client{Endpoint: d.flags.rgwEndpoint, AccessKey: access, SecretKey: secret, HTTP: &http.Client{Timeout: time.Minute}}, nil
}

// rgwJob registers the identity provider as an OIDC provider of the S3
// store, trusted through the lab CA's thumbprints and those of the realm's
// signing certificates.
func rgwJob(ctx context.Context, f sharedFlags, _ []string, stdout io.Writer) (*summary.Summary, error) {
	d, err := connect(ctx, f, stdout)
	if err != nil {
		return nil, err
	}
	if f.openbaoCA == "" {
		return nil, errors.New("missing --openbao-ca, the lab CA the identity provider's certificate chains to")
	}
	thumbs, err := thumbprints(f.openbaoCA)
	if err != nil {
		return nil, err
	}
	client, err := d.rgwClient(ctx)
	if err != nil {
		return nil, err
	}
	signing, err := d.realmSigningThumbprints(ctx)
	if err != nil {
		return nil, err
	}
	thumbs = append(thumbs, signing...)
	return rgw.RegisterKeycloakObjects(ctx, rgw.KeycloakConfig{Zone: f.zone, Thumbprints: thumbs, Conformance: f.conformance}, client)
}

// realmSigningThumbprints reads realm officina's keys document from the
// identity provider (at most rgw.MaxRealmKeysBytes) and returns the
// thumbprints of its signing certificates.
func (d *deps) realmSigningThumbprints(ctx context.Context) ([]string, error) {
	url := d.flags.keycloak() + rgw.RealmKeysPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil) //nolint:gosec // the identity provider of the job's own --zone or --keycloak-url flag
	if err != nil {
		return nil, err
	}
	resp, err := d.lab.Do(req) //nolint:gosec // the identity provider of the job's own --zone or --keycloak-url flag, through the lab CA
	if err != nil {
		return nil, fmt.Errorf("read the realm's keys %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("read the realm's keys %s: status %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, rgw.MaxRealmKeysBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read the realm's keys %s: %w", url, err)
	}
	if len(body) > rgw.MaxRealmKeysBytes {
		return nil, fmt.Errorf("read the realm's keys %s: more than %d bytes", url, rgw.MaxRealmKeysBytes)
	}
	return rgw.SigningThumbprints(body)
}

// tools updates the registry after its OIDC client secret was rotated.
type tools struct{ d *deps }

func (t tools) SetHarborClientSecret(ctx context.Context, _ string) error {
	return harbor.ApplyClientSecret(ctx, harbor.Config{Zone: t.d.flags.zone, Log: t.d.log}, t.d.harbor(), t.d.store)
}

// rotateSecretsJob renews the managed secrets of the scope and reports
// their names as a JSON array on the line "rotated: [...]" and, with
// --rotated-file, in that file, which the rotation workflow returns as its
// output parameter.
func rotateSecretsJob(ctx context.Context, f sharedFlags, _ []string, stdout io.Writer) (*summary.Summary, error) {
	inv, err := rotation.LoadInventory(f.inventory)
	if err != nil {
		return nil, err
	}
	d, err := connect(ctx, f, stdout)
	if err != nil {
		return nil, err
	}
	hs, err := d.store.Read(ctx, sso.HandshakeClientPath)
	if err != nil {
		return nil, err
	}
	if hs == nil || hs.Data["clientSecret"] == "" {
		return nil, fmt.Errorf("no client secret at %s", sso.HandshakeClientPath)
	}
	kc, err := d.keycloak().Rotator(ctx, sso.HandshakeClient, hs.Data["clientSecret"])
	if err != nil {
		return nil, err
	}
	s3, err := d.rgwClient(ctx)
	if err != nil {
		return nil, err
	}
	res, runErr := rotation.Run(ctx, rotation.Config{Scope: f.scope, MaxAgeDays: f.maxAgeDays, Inventory: inv, Conformance: f.conformance},
		rotation.Deps{Store: d.store, Keycloak: kc, Tools: tools{d}, RGW: s3, Database: d.kube, Cluster: d.kube, Log: stdout})
	if err := writeRotated(f.rotatedFile, res.Rotated, stdout); err != nil && runErr == nil {
		runErr = err
	}
	s := none()
	for _, name := range res.Rotated {
		s.Add(summary.Secret, name, summary.Rotated)
	}
	return s, runErr
}

func writeRotated(path string, names []string, stdout io.Writer) error {
	if names == nil {
		names = []string{}
	}
	data, err := json.Marshal(names)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(stdout, "rotated: %s\n", data); err != nil {
		return err
	}
	if path == "" {
		return nil
	}
	return os.WriteFile(path, data, 0o600)
}
