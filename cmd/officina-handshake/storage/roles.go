// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"fmt"
	"reflect"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/internal/summary"
)

const (
	policyVersion = "2012-10-17"
	s3ARN         = "arn:aws:s3:::"
	// deployerSubject is the deployer's service account.
	deployerSubject = "system:serviceaccount:officina-system:officina-bootloader"
	// conformanceSubject is the conformance runner's service account (test labs).
	conformanceSubject = "system:serviceaccount:officina-conformance:officina-conformance"
	// workflowSubjects matches every service account of officina-workflows.
	workflowSubjects = "system:serviceaccount:officina-workflows:*"
)

// defaultSession is the maximum session of every role, in seconds: one hour,
// the shortest maximum the object gateway accepts for a role (it refuses a
// role with less). A role that should be held for less time, such as
// worm-probe, gets its short session from whoever assumes it, in the
// duration of the request.
const defaultSession = 3600

func allow(actions []string, resources ...string) Statement {
	return Statement{Effect: "Allow", Action: actions, Resource: resources}
}

func policy(st ...Statement) PolicyDocument {
	return PolicyDocument{Version: policyVersion, Statement: st}
}

func obj(bucket, prefix string) string { return s3ARN + bucket + "/" + prefix }

func bucketARN(bucket string) string { return s3ARN + bucket }

// trust lets tokens of the service-account issuer for the given subject (an
// exact name, or a pattern ending in "*") assume the role.
func trust(issuer, subject string) PolicyDocument {
	host := issuerHost(issuer)
	op := "StringEquals"
	if subject[len(subject)-1] == '*' {
		op = "StringLike"
	}
	cond := map[string]map[string][]string{
		"StringEquals": {host + ":aud": {Audience}},
	}
	if op == "StringEquals" {
		cond["StringEquals"][host+":sub"] = []string{subject}
	} else {
		cond[op] = map[string][]string{host + ":sub": {subject}}
	}
	return policy(Statement{
		Effect:    "Allow",
		Principal: map[string][]string{"Federated": {"arn:aws:iam:::oidc-provider/" + host}},
		Action:    []string{"sts:AssumeRoleWithWebIdentity"},
		Condition: cond,
	})
}

// AdminGroup is the platform role whose identity-provider tokens may assume
// the deployer's evidence roles.
const AdminGroup = "officina-admin"

// DeployerClient is the identity-provider client of the deployer, through
// which operators sign in.
const DeployerClient = "officina-bootloader"

// deployerTrust is the trust of the deployer's evidence roles: the
// deployer's service account (in-cluster checks) and, with the lab zone,
// the access tokens of realm officina whose groups claim holds
// officina-admin (the signed-in operator of apply and destroy). On a test
// lab, whose provider registration also trusts the conformance runner's
// client, those tokens must also have been issued to the deployer's client
// (claim azp).
func deployerTrust(cfg Config) PolicyDocument {
	doc := trust(cfg.IssuerURL, deployerSubject)
	if cfg.KeycloakZone == "" {
		return doc
	}
	host := "keycloak." + cfg.KeycloakZone + "/realms/officina"
	cond := map[string]map[string][]string{"ForAnyValue:StringEquals": {host + ":groups": {AdminGroup}}}
	if cfg.ConformanceEnabled {
		cond["StringEquals"] = map[string][]string{host + ":azp": {DeployerClient}}
	}
	doc.Statement = append(doc.Statement, Statement{
		Effect:    "Allow",
		Principal: map[string][]string{"Federated": {"arn:aws:iam:::oidc-provider/" + host}},
		Action:    []string{"sts:AssumeRoleWithWebIdentity"},
		Condition: cond,
	})
	return doc
}

// roles returns the STS roles of the lab with their trust and permissions.
// Every writer that sends retention headers holds PutObjectRetention on
// exactly the prefixes it writes.
func roles(cfg Config) []Role {
	put := []string{"s3:PutObject", "s3:PutObjectRetention"}
	rw := []string{"s3:GetObject", "s3:PutObject", "s3:DeleteObject"}
	readVersions := []string{"s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectRetention"}
	probeWrites := []string{"s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutObject", "s3:PutObjectRetention", "s3:BypassGovernanceRetention"}

	out := []Role{
		{
			Name:  "argo-artifacts-rw", //nolint:misspell // fixed role name
			Trust: trust(cfg.IssuerURL, workflowSubjects),
			Policy: policy(
				allow(rw, obj(ArtifactsBucket, "*")),
				allow([]string{"s3:ListBucket"}, bucketARN(ArtifactsBucket)),
			),
			MaxSessionDuration: defaultSession,
		},
		{
			Name:  "evidence-writer",
			Trust: deployerTrust(cfg),
			Policy: policy(
				allow(put, obj(EvidenceBucket, "records/*"), obj(EvidenceBucket, "smoke/*"), obj(AuditBucket, "audit/deployer/*")),
				allow([]string{"s3:GetObject"}, obj(EvidenceBucket, "*")),
				allow([]string{"s3:ListBucket"}, bucketARN(EvidenceBucket)),
			),
			MaxSessionDuration: defaultSession,
		},
		{
			Name:  "export-reader",
			Trust: deployerTrust(cfg),
			Policy: policy(
				allow([]string{"s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectRetention"}, obj(EvidenceBucket, "*"), obj(AuditBucket, "*")),
				allow([]string{"s3:ListBucket", "s3:ListBucketVersions"}, bucketARN(EvidenceBucket), bucketARN(AuditBucket)),
			),
			MaxSessionDuration: defaultSession,
		},
		{
			Name:  "worm-probe",
			Trust: trust(cfg.IssuerURL, deployerSubject),
			Policy: policy(
				allow(probeWrites, obj(EvidenceBucket, "smoke/*"), obj(EvidenceBucket, "records/*"), obj(AuditBucket, "audit/*")),
				allow(readVersions, obj(EvidenceBucket, "*"), obj(AuditBucket, "*")),
				allow([]string{"s3:ListBucketVersions"}, bucketARN(EvidenceBucket), bucketARN(AuditBucket)),
			),
			MaxSessionDuration: defaultSession,
		},
	}
	if cfg.ConformanceEnabled {
		listConformance := allow([]string{"s3:ListBucket"}, bucketARN(EvidenceBucket))
		listConformance.Condition = map[string]map[string][]string{"StringLike": {"s3:prefix": {"conformance/*"}}}
		listDeployerAudit := allow([]string{"s3:ListBucket"}, bucketARN(AuditBucket))
		listDeployerAudit.Condition = map[string]map[string][]string{"StringLike": {"s3:prefix": {"audit/deployer/*"}}}
		out = append(out, Role{
			Name:  "conformance-writer",
			Trust: trust(cfg.IssuerURL, conformanceSubject),
			Policy: policy(
				allow(append(put, "s3:GetObject"), obj(EvidenceBucket, "conformance/*")),
				listConformance,
				// The interruption scenario counts the deployer's
				// re-initialisations of the secret store: read only.
				allow([]string{"s3:GetObject"}, obj(AuditBucket, "audit/deployer/*")),
				listDeployerAudit,
			),
			MaxSessionDuration: defaultSession,
		})
	}
	return out
}

// ensureRoles creates every missing role and updates a role whose trust,
// permissions or maximum session differ.
func ensureRoles(ctx context.Context, cfg Config, rgw RGW, _ Store, res *Result) error {
	for _, r := range roles(cfg) {
		cur, err := rgw.GetRole(ctx, r.Name)
		if err != nil {
			return fmt.Errorf("role %s: %w", r.Name, err)
		}
		switch {
		case cur == nil:
			if err := rgw.CreateRole(ctx, r); err != nil {
				return fmt.Errorf("create role %s: %w", r.Name, err)
			}
			res.add(summary.Role, r.Name, summary.Created)
		case !reflect.DeepEqual(*cur, r):
			if err := rgw.UpdateRole(ctx, r); err != nil {
				return fmt.Errorf("update role %s: %w", r.Name, err)
			}
			res.add(summary.Role, r.Name, summary.Updated)
		}
	}
	return nil
}
