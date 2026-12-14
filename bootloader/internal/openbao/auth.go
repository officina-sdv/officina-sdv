// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"
)

// Kubernetes auth roles: each consumer authenticates with its own service
// account and gets only its own policy.
type role struct {
	name, serviceAccount, namespace string
	// also are further service accounts of the namespace bound to the role.
	also []string
}

var roles = []role{
	{name: "external-secrets", serviceAccount: "external-secrets", namespace: "external-secrets"},
	// The secret rotation workflow runs as officina-secret-rotation with the
	// same role and policy as the handshake jobs.
	{name: "officina-handshake", serviceAccount: "officina-handshake", namespace: "officina-handshake", also: []string{"officina-secret-rotation"}},
	{name: "officina-bootloader", serviceAccount: "officina-bootloader", namespace: SystemNamespace},
	// The store of the CI robot pull Secrets: External Secrets with a policy
	// that reads only the robot paths.
	{name: "external-secrets-robots", serviceAccount: "external-secrets", namespace: "external-secrets"},
}

// robotPaths are the CI robot secrets the handshake writes.
const robotPaths = "officina/harbor/robots/*"

// deployerEntries are the KV entries the deployer writes.
var deployerEntries = []string{
	"officina/harbor/internal", "officina/harbor/secret-key", "officina/argocd/server-key",
	"officina/keycloak/db", "officina/pki/ca", "officina/rgw/sts-key",
}

// harborAdminPath is Harbor's local admin password: created once by the
// deployer at stage 3, which can never read it; read and rotated only by
// officina-handshake.
const harborAdminPath = "officina/harbor/admin"

// smokeUsersPath holds the stable smoke users' passwords on test labs: the
// handshake writes them and the one Secret the conformance runner reads;
// nothing syncs them elsewhere.
const smokeUsersPath = "officina/sso/smoke-users"

// handshakeEntries are the KV entries officina-handshake writes and reads.
var handshakeEntries = []string{
	harborAdminPath, "officina/keycloak/break-glass",
	"officina/keycloak/handshake-client", "officina/keycloak/db",
	"officina/rgw/admin", "officina/rgw/audit-collector",
	"officina/harbor/internal", "officina/argocd/server-key",
	"officina/sso/*", "officina/harbor/robots/*",
}

func block(path string, caps ...string) string {
	return `path "` + path + `" {` + "\n  capabilities = [\"" + strings.Join(caps, `", "`) + "\"]\n}\n"
}

// Policies returns the ACL policy of each Kubernetes auth role. None grants
// sudo or any write below sys/ or auth/token/.
func Policies() map[string]string {
	var bl strings.Builder
	bl.WriteString("# officina-bootloader: its own entries, KV metadata for the age check, signing.\n")
	for _, e := range deployerEntries {
		bl.WriteString(block("kv/data/"+e, "create", "read", "update"))
		bl.WriteString(block("kv/metadata/"+e, "create", "read", "update", "list"))
	}
	bl.WriteString(block("kv/data/"+harborAdminPath, "create"))
	bl.WriteString(block("kv/metadata/"+harborAdminPath, "create", "read", "update", "list"))
	bl.WriteString(block("kv/metadata/officina/*", "read", "list"))
	bl.WriteString(block("kv/data/"+firstAdminPath, "read", "delete"))
	bl.WriteString(block("kv/destroy/"+firstAdminPath, "update"))
	bl.WriteString(block("kv/metadata/"+firstAdminPath, "read", "list", "delete"))
	bl.WriteString(block("transit/sign/"+SigningKey, "update"))
	bl.WriteString(block("transit/sign/"+SigningKey+"/*", "update"))
	bl.WriteString(block("transit/keys/"+SigningKey, "read"))

	var es strings.Builder
	es.WriteString("# external-secrets: reads the platform's entries, never break-glass or hand-over values.\n")
	es.WriteString(block("kv/data/officina/*", "read"))
	es.WriteString(block("kv/metadata/officina/*", "read", "list"))
	es.WriteString(block("kv/data/"+harborAdminPath, "deny"))
	es.WriteString(block("kv/data/officina/keycloak/break-glass", "deny"))
	es.WriteString(block("kv/data/officina/handover/*", "deny"))
	es.WriteString(block("kv/data/"+smokeUsersPath, "deny"))
	es.WriteString(block("kv/data/"+robotPaths, "deny"))

	var rs strings.Builder
	rs.WriteString("# external-secrets-robots: reads the CI robot secrets, nothing else.\n")
	rs.WriteString(block("kv/data/"+robotPaths, "read"))
	rs.WriteString(block("kv/metadata/"+robotPaths, "read", "list"))

	var hs strings.Builder
	hs.WriteString("# officina-handshake: break-glass passwords, SSO and RGW credentials, rotation.\n")
	for _, e := range handshakeEntries {
		hs.WriteString(block("kv/data/"+e, "create", "read", "update"))
		hs.WriteString(block("kv/metadata/"+e, "create", "read", "update", "list"))
	}
	hs.WriteString(block("kv/data/"+firstAdminPath, "create"))

	return map[string]string{
		"officina-bootloader":     bl.String(),
		"external-secrets":        es.String(),
		"external-secrets-robots": rs.String(),
		"officina-handshake":      hs.String(),
	}
}

// conformanceRole is the role of the conformance scenarios on test labs:
// the default service account of officina-smoke, which reads and writes
// only under kv/officina/smoke/.
var conformanceRole = role{name: "officina-smoke", serviceAccount: "default", namespace: "officina-smoke"}

// ConformancePolicy returns the ACL policy of the role officina-smoke, which
// exists only on labs with conformance enabled.
func ConformancePolicy() string {
	var b strings.Builder
	b.WriteString("# officina-smoke: scenario values under kv/officina/smoke/ on test labs, nothing else.\n")
	b.WriteString(block("kv/data/officina/smoke/*", "create", "read", "update", "delete"))
	b.WriteString(block("kv/metadata/officina/smoke/*", "read", "list", "delete"))
	return b.String()
}

// runnerRole is the role of the conformance runner on test labs: the
// service account officina-conformance, which reads secret metadata and
// never a value. The runner requests its token with the audience openbao.
var runnerRole = role{name: "officina-conformance", serviceAccount: "officina-conformance", namespace: "officina-conformance"}

// RunnerAudience is the audience of the runner's projected token.
const RunnerAudience = "openbao"

// RunnerPolicy returns the ACL policy of the role officina-conformance:
// read and list on the metadata of the platform's entries, nothing else.
func RunnerPolicy() string {
	var b strings.Builder
	b.WriteString("# officina-conformance: secret metadata (rotatedAt, paths) for the secret age check; never a value.\n")
	b.WriteString(block("kv/metadata/officina/*", "read", "list"))
	b.WriteString("# The re-run scenario ages the rotatedAt of the S3 store keys; custom metadata only.\n")
	b.WriteString(block("kv/metadata/officina/rgw/*", "read", "list", "update"))
	return b.String()
}

// configureConformance creates the roles officina-smoke and
// officina-conformance and their policies on a test lab, and deletes them
// otherwise, so that leftovers of an earlier configuration go. Deleting a
// missing role or policy succeeds.
func (s *Setup) configureConformance(ctx context.Context) error {
	type conf struct {
		r      role
		policy string
		body   map[string]any
	}
	runner := roleBody(runnerRole)
	runner["audience"] = RunnerAudience
	all := []conf{
		{conformanceRole, ConformancePolicy(), roleBody(conformanceRole)},
		{runnerRole, RunnerPolicy(), runner},
	}
	for _, c := range all {
		if !s.ConformanceEnabled {
			for _, p := range []string{"auth/kubernetes/role/" + c.r.name, "sys/policies/acl/" + c.r.name} {
				var ae *APIError
				if err := s.Client.do(ctx, http.MethodDelete, p, nil, nil); err != nil && (!errors.As(err, &ae) || ae.Status != http.StatusNotFound) {
					return err
				}
			}
			continue
		}
		if err := s.Client.do(ctx, http.MethodPut, "sys/policies/acl/"+c.r.name, map[string]any{"policy": c.policy}, nil); err != nil {
			return err
		}
		if err := s.Client.do(ctx, http.MethodPost, "auth/kubernetes/role/"+c.r.name, c.body, nil); err != nil {
			return err
		}
	}
	return nil
}

func roleBody(r role) map[string]any {
	return map[string]any{
		"bound_service_account_names":      append([]string{r.serviceAccount}, r.also...),
		"bound_service_account_namespaces": []string{r.namespace},
		"token_policies":                   []string{r.name},
		"token_ttl":                        "1h",
		"token_max_ttl":                    "1h",
	}
}

// configureAuth installs the policies, enables Kubernetes auth and creates
// one role per consumer, and the conformance role on test labs.
func (s *Setup) configureAuth(ctx context.Context) error {
	pols := Policies()
	names := make([]string, 0, len(pols))
	for n := range pols {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := s.Client.do(ctx, http.MethodPut, "sys/policies/acl/"+n, map[string]any{"policy": pols[n]}, nil); err != nil {
			return err
		}
	}
	if err := s.enable(ctx, "sys/auth", "kubernetes/", map[string]any{"type": "kubernetes"}); err != nil {
		return err
	}
	if err := s.Client.do(ctx, http.MethodPost, "auth/kubernetes/config",
		map[string]any{"kubernetes_host": "https://kubernetes.default.svc"}, nil); err != nil {
		return err
	}
	for _, r := range roles {
		if err := s.Client.do(ctx, http.MethodPost, "auth/kubernetes/role/"+r.name, roleBody(r), nil); err != nil {
			return err
		}
	}
	return s.configureConformance(ctx)
}

// enable mounts a secrets engine or an auth method unless it is mounted.
func (s *Setup) enable(ctx context.Context, list, name string, body map[string]any) error {
	var r struct {
		Data map[string]any `json:"data"`
	}
	if err := s.Client.do(ctx, http.MethodGet, list, nil, &r); err != nil {
		return err
	}
	if _, ok := r.Data[name]; ok {
		return nil
	}
	return s.Client.do(ctx, http.MethodPost, list+"/"+strings.TrimSuffix(name, "/"), body, nil)
}
