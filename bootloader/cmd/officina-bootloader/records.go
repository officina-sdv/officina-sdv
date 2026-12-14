// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/evidence"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/inventory"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/lock"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/mirror"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/planner"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// errNoSecretMetadata means the secret store cannot be read yet (a fresh
// lab, or a lab before stage 3): plan lists no overdue secret.
var errNoSecretMetadata = errors.New("the secret store's metadata cannot be read yet")

// addLabState adds to an installed lab's plan the managed secrets older
// than their maximum age and a warning per open break-glass alert.
func (s *session) addLabState(ctx context.Context, p *planner.Plan) error {
	if s.fresh() {
		return nil
	}
	alerts, err := audit.Alerts{Kube: s.kube}.List(ctx)
	if err != nil {
		return fmt.Errorf("break-glass alerts: %w", err)
	}
	for _, a := range audit.Unacknowledged(alerts) {
		p.Warnings = append(p.Warnings, planner.Warning{Name: "alert.open", Message: fmt.Sprintf(
			"break-glass alert %s (%s, %s) is open; review it and acknowledge it with officina-bootloader alerts ack %s",
			a.ID, a.Account, a.Time, a.ID)})
	}
	s.warnLeftBehind(ctx, p)
	read := s.d.secretMeta
	if read == nil {
		read = s.productionSecretMeta
	}
	meta, err := read(ctx)
	if errors.Is(err, errNoSecretMetadata) {
		return nil
	}
	if err != nil {
		return err
	}
	inv, err := openbao.LoadManagedSecrets(managedSecretsFile)
	if err != nil {
		return err
	}
	overdue, err := planner.OverdueSecrets(ctx, inv, meta, s.cfg.Secrets.MaxAgeDays, s.d.now())
	if err != nil {
		return err
	}
	p.Infrastructure.Changes = append(p.Infrastructure.Changes, overdue...)
	p.ChangeCount += len(overdue)
	return nil
}

// productionSecretMeta reads the secret store's metadata through the API
// server's pod proxy, logged in with the deployer's own Kubernetes auth role.
func (s *session) productionSecretMeta(ctx context.Context) (planner.MetadataReader, error) {
	c, err := s.deployerSecretStore(ctx)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// deployerSecretStore is the secret store client of the run, reached
// through the API server's pod proxy and logged in with the deployer's own
// Kubernetes auth role; errNoSecretMetadata while it cannot be reached.
func (s *session) deployerSecretStore(ctx context.Context) (*openbao.Client, error) {
	if s.fresh() || s.d.cluster == nil {
		return nil, errNoSecretMetadata
	}
	kc := s.d.cluster.kubeconfig(ctx)
	if kc == "" {
		return nil, errNoSecretMetadata
	}
	rc, err := clientcmd.BuildConfigFromFlags("", kc)
	if err != nil {
		return nil, err
	}
	c, err := stages.OpenBaoPodClient(rc, "openbao-0")
	if err != nil {
		return nil, err
	}
	tok, err := stages.DeployerToken(ctx, s.kube, c)
	if err != nil {
		return nil, errNoSecretMetadata
	}
	c.SetToken(tok)
	return c, nil
}

// signingKeyPEM returns the platform signing public key: the one stage 3
// handed to this run, or the one published in the cluster.
func (s *session) signingKeyPEM(ctx context.Context) (string, error) {
	if s.signingKey != "" {
		return s.signingKey, nil
	}
	if s.kube == nil {
		return "", errors.New("no cluster")
	}
	cm, err := s.kube.CoreV1().ConfigMaps(openbao.SystemNamespace).Get(ctx, openbao.SigningKeyConfigMap, metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("the published signing key: %w", err)
	}
	return cm.Data[openbao.SigningKeyField], nil
}

// signatureLookup returns the run's signature lookup: the injected one, or
// cosign with the published public key.
func (s *session) signatureLookup(pub string) (inventory.Signatures, error) {
	if s.d.signatures != nil {
		return s.d.signatures, nil
	}
	dir := filepath.Join(runRoot, s.runID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	keyFile := filepath.Join(dir, "platform-signing.pub")
	if err := os.WriteFile(keyFile, []byte(pub), 0o600); err != nil {
		return nil, err
	}
	return mirror.CosignSigner{PublicKeyFile: keyFile, WorkDir: dir,
		CACertFile: filepath.Join(s.d.fsRoot, s.cfg.CertificateAuthority.Certificate)}, nil
}

// buildRecord builds this run's InstallEvidenceRecord through the common
// evidence builder, with the component manifest of the running lab when the
// cluster and the signing key exist.
func (s *session) buildRecord(ctx context.Context, startedAt time.Time, timings []stages.StageTiming, smoke smokeOutcome, outcome evidence.Outcome) (*evidence.Record, error) {
	// The record is built at the end of the run, possibly hours after the
	// session took its client.
	s.refreshKube(ctx)
	in := evidence.Input{
		RunID: s.runID, LabName: s.cfg.Lab.Name, Profile: s.cfg.Profile, Target: s.cfg.Target(),
		Identity: s.self, GitRevision: s.cfg.Git.Revision,
		ConfigPath: filepath.Join(s.d.fsRoot, s.g.config), StartedAt: startedAt, EndedAt: s.d.now(),
		Operator: evidence.Operator{Username: s.operator.Username, Verified: s.operator.Verified,
			OSUser: s.operator.OSUser, DeclaredName: s.operator.DeclaredName},
		StateDir: s.d.stateDir, Outcome: outcome,
		Smoke: evidence.Smoke{Verdict: "fail", Checks: smoke.Checks},
	}
	if smoke.Passed {
		in.Smoke.Verdict = "pass"
	}
	if in.Smoke.Checks == nil {
		in.Smoke.Checks = []evidence.CheckResult{}
	}
	for _, t := range timings {
		in.Stages = append(in.Stages, evidence.StageTiming{Name: t.Name, StartedAt: t.StartedAt, EndedAt: t.EndedAt})
	}
	if pub, err := s.signingKeyPEM(ctx); err == nil && pub != "" {
		if fp, err := openbao.KeyFingerprint(pub); err == nil {
			in.SigningKey = &evidence.SigningKey{PublicKeyPEM: pub, Fingerprint: fp}
		}
		if s.kube != nil {
			if m, err := s.manifest(ctx, pub); err == nil {
				in.Manifest = m
			} else if outcome.Result == evidence.ResultCompleted {
				return nil, fmt.Errorf("component manifest: %w", err)
			}
		}
	}
	return evidence.Build(in)
}

// manifest builds the component manifest of the running lab.
func (s *session) manifest(ctx context.Context, pub string) (*inventory.Manifest, error) {
	// The lab's lock: a test lab's configured handshake image is a locked one.
	l, err := labLock(s.cfg)
	if err != nil {
		return nil, err
	}
	ex, err := lock.LoadBootstrapExceptions(bootstrapExceptionsFile)
	if err != nil {
		return nil, err
	}
	sig, err := s.signatureLookup(pub)
	if err != nil {
		return nil, err
	}
	return inventory.Build(ctx, inventory.Input{
		Lock: l, DNSZone: s.cfg.Lab.DNSZone, Identity: s.self, DeployerVersion: s.cfg.Git.Revision,
		Signatures: sig, Kube: s.kube, Exceptions: ex,
	})
}

// storeBuilt stores a built record, or keeps it pending.
func (s *session) storeBuilt(ctx context.Context, startedAt time.Time, r *evidence.Record) error {
	data, err := r.JSON()
	if err != nil {
		return err
	}
	return s.storeRecord(ctx, evidence.ObjectKey(s.cfg.Lab.Name, s.runID, startedAt), data)
}

// raiseSpooledAlerts raises the alerts earlier runs kept on the state volume.
func (s *session) raiseSpooledAlerts(ctx context.Context) error {
	if s.kube == nil {
		return nil
	}
	_, err := audit.RaiseSpooled(ctx, audit.Alerts{Kube: s.kube}, s.d.stateDir)
	return err
}
