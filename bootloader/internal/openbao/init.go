// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

	"k8s.io/client-go/kubernetes"
)

// Names shared with the rest of the deployer.
const (
	// SystemNamespace holds the hand-over and signing-key ConfigMaps.
	SystemNamespace = "officina-system"
	// DefaultStateDir is the deployer's state volume.
	DefaultStateDir = "/var/lib/officina-bootloader"
	// SigningKey is the non-exportable transit key that signs images.
	SigningKey = "officina-platform-signing"
	// SigningKeyConfigMap publishes the signing public key (key cosign.pub).
	SigningKeyConfigMap = "platform-signing-key"
	// SigningKeyField is the key of the public key in SigningKeyConfigMap.
	SigningKeyField = "cosign.pub"
	// AuditFilePath is the file audit device on the persistent audit volume.
	AuditFilePath = "/openbao/audit/audit.log"
	// AuditCollectorURL is the target of the http audit device: the audit
	// collector, which the GitOps waves install after stage 3.
	AuditCollectorURL = "https://audit-collector.officina-audit-collector.svc:9880/openbao"
	// AuditReinit is the audit action of a re-initialisation.
	AuditReinit = "deployer.openbao-reinit"
)

// ShareReader reads shares typed at the terminal (never from arguments or
// files).
type ShareReader interface {
	ReadShares(ctx context.Context, set ShareSet, n int) ([]string, error)
}

// Setup initialises and configures OpenBao on the first install, and resumes
// an interrupted first install.
type Setup struct {
	Client *Client
	Kube   kubernetes.Interface
	// StateDir is the deployer's state volume (hand-over files).
	StateDir string
	RunID    string
	// The static unseal key is not an input: its unseal-key shares were
	// written at generation in stage 1, and the recovery shares are appended
	// to the same hand-over file.
	// CAKeyPEM is the lab CA key, stored at kv/officina/pki/ca.
	CAKeyPEM []byte
	// Terminal shows the hand-over once.
	Terminal io.Writer
	// Log receives progress messages, never secret material.
	Log io.Writer
	// Shares reads recovery shares when the hand-over file is gone.
	Shares ShareReader
	// ResetStorage scales OpenBao to zero, deletes its Raft volumes and
	// starts it again, uninitialised.
	ResetStorage func(ctx context.Context) error
	// Audit records an audit event of the run.
	Audit func(ctx context.Context, action string) error
	// ConformanceEnabled creates the role officina-smoke of the
	// conformance scenarios (test labs); false deletes it.
	ConformanceEnabled bool
	// Fault, when set, is called at the fault points of a first install:
	// FaultAfterInit right after init, before the recovery shares are
	// written, and FaultDuringConfiguration once they are written, before
	// the configuration.
	Fault func(point string)
}

// Fault points of a first install.
const (
	FaultAfterInit           = "after-init"
	FaultDuringConfiguration = "during-configuration"
)

func (s *Setup) fault(point string) {
	if s.Fault != nil {
		s.Fault(point)
	}
}

// Result is the outcome of a setup run.
type Result struct {
	// HandoverPath is the hand-over file written by this run, if any.
	HandoverPath string
	// PublicKeyPEM is the signing public key.
	PublicKeyPEM string
	// Reinitialised reports a re-initialisation (state initialising).
	Reinitialised bool
	// RootGenerated reports a resume through generate-root.
	RootGenerated bool
}

func (s *Setup) logf(format string, args ...any) {
	if s.Log != nil {
		fmt.Fprintf(s.Log, format+"\n", args...)
	}
}

// Run initialises OpenBao when it is uninitialised, hands over both share
// sets right after init, configures it and revokes the root token. On a
// configured OpenBao it changes nothing.
func (s *Setup) Run(ctx context.Context) (Result, error) {
	var res Result
	initialised, err := s.Client.Initialised(ctx)
	if err != nil {
		return res, err
	}
	st, err := readHandoverState(ctx, s.Kube)
	if err != nil {
		return res, err
	}
	switch {
	case initialised && st.State == StateConfigured:
		s.logf("openbao: already configured")
		res.PublicKeyPEM, err = publishedPublicKey(ctx, s.Kube)
		return res, err
	case initialised && st.State == StateHandedOver:
		if err := s.resume(ctx, st); err != nil {
			return res, err
		}
		res.RootGenerated = true
	case initialised && st.State == StateInitialising:
		s.logf("openbao: initialised by a run that stopped before the hand-over; re-initialising")
		if s.ResetStorage == nil {
			return res, errors.New("openbao: re-initialisation needs the storage reset")
		}
		if err := s.ResetStorage(ctx); err != nil {
			return res, fmt.Errorf("openbao: delete the Raft storage: %w", err)
		}
		if s.Audit != nil {
			if err := s.Audit(ctx, AuditReinit); err != nil {
				return res, err
			}
		}
		res.Reinitialised = true
		if res.HandoverPath, err = s.initialise(ctx); err != nil {
			return res, err
		}
	case initialised:
		return res, fmt.Errorf("openbao: initialised, but ConfigMap %s/%s does not record a hand-over", SystemNamespace, HandoverConfigMap)
	case st.State == StateHandedOver || st.State == StateConfigured:
		return res, fmt.Errorf("openbao: uninitialised, but the hand-over state is %q; its storage was lost", st.State)
	default:
		if res.HandoverPath, err = s.initialise(ctx); err != nil {
			return res, err
		}
	}
	if res.PublicKeyPEM, err = s.configure(ctx); err != nil {
		return res, err
	}
	if err := s.Client.do(ctx, http.MethodPost, "auth/token/revoke-self", nil, nil); err != nil {
		return res, fmt.Errorf("openbao: revoke the root token: %w", err)
	}
	s.Client.SetToken("")
	cur, err := readHandoverState(ctx, s.Kube)
	if err != nil {
		return res, err
	}
	cur.State = StateConfigured
	if err := writeHandoverState(ctx, s.Kube, cur); err != nil {
		return res, err
	}
	s.logf("openbao: configured, root token revoked")
	return res, nil
}

// initialise runs init with the static seal's recovery shares, enables the
// file audit device and writes the hand-over before anything else.
func (s *Setup) initialise(ctx context.Context) (string, error) {
	if err := writeHandoverState(ctx, s.Kube, handoverState{State: StateInitialising, RunID: s.RunID}); err != nil {
		return "", err
	}
	var r struct {
		RecoveryKeys []string `json:"recovery_keys_base64"`
		RootToken    string   `json:"root_token"`
	}
	body := map[string]any{"recovery_shares": ShareCount, "recovery_threshold": ShareThreshold}
	if err := s.Client.do(ctx, http.MethodPost, "sys/init", body, &r); err != nil {
		return "", err
	}
	if r.RootToken == "" || len(r.RecoveryKeys) != ShareCount {
		return "", errors.New("openbao: init returned no root token or not five recovery shares")
	}
	s.Client.SetToken(r.RootToken)
	s.logf("openbao: initialised")
	s.fault(FaultAfterInit)
	// The audit devices are declared in the server configuration and
	// already record every request; the hand-over comes first.
	recovery := make([]Share, len(r.RecoveryKeys))
	for i, k := range r.RecoveryKeys {
		recovery[i] = NewShare(RecoverySet, i+1, k)
	}
	path, sum, err := appendRecoveryShares(s.StateDir, s.RunID, recovery)
	if err != nil {
		return "", err
	}
	if err := writeHandoverState(ctx, s.Kube, handoverState{State: StateHandedOver, RunID: handoverRunID(path), SHA256: sum}); err != nil {
		return "", err
	}
	if s.Terminal != nil {
		fmt.Fprint(s.Terminal, recoveryText(recovery))
		fmt.Fprintf(s.Terminal, "\nThe hand-over in %s (mode 0600) now holds both share sets. Store them apart from each other, then remove the file.\n", path)
	}
	s.logf("openbao: hand-over written to %s", path)
	s.fault(FaultDuringConfiguration)
	return path, nil
}

// configure completes the configuration; every step is idempotent, so an
// interrupted configuration is completed by the next run.
func (s *Setup) configure(ctx context.Context) (string, error) {
	if err := s.checkAudit(ctx); err != nil {
		return "", err
	}
	if err := s.configureKV(ctx); err != nil {
		return "", err
	}
	pub, err := s.configureTransit(ctx)
	if err != nil {
		return "", err
	}
	if err := s.configureAuth(ctx); err != nil {
		return "", err
	}
	if err := s.storeGenerated(ctx); err != nil {
		return "", err
	}
	if err := publishPublicKey(ctx, s.Kube, pub); err != nil {
		return "", err
	}
	return pub, nil
}
