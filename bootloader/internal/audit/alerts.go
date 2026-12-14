// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Accounts that raise a BreakGlassAlert.
const (
	AccountHarborAdmin        = "harbor/admin"
	AccountKeycloakBreakGlass = "keycloak/break-glass"
	AccountUnverifiedIdentity = "deployer/unverified-identity"
)

// Rotation states of an alert.
const (
	RotationPending       = "pending"
	RotationDone          = "done"
	RotationFailed        = "failed"
	RotationNotApplicable = "not-applicable"
)

// States of an alert.
const (
	StateRaised         = "raised"
	StateRotated        = "rotated"
	StateOpen           = "open"
	StateClosed         = "closed"
	StateRotationFailed = "rotation-failed"
)

// Where alerts live: a Warning Event and an entry of a ConfigMap in
// officina-system, or a file under the state volume's alerts-spool/ while
// the cluster cannot be reached.
const (
	AlertsNamespace = "officina-system"
	AlertsConfigMap = "break-glass-alerts"
	AlertSpoolDir   = "alerts-spool"
)

const adminRole = "officina-admin"

// AlertOperator is who an alert is attributed to.
type AlertOperator struct {
	Username     string `json:"username,omitempty"`
	Verified     bool   `json:"verified"`
	DeclaredName string `json:"declaredName,omitempty"`
	OSUser       string `json:"osUser,omitempty"`
	Reason       string `json:"reason,omitempty"`
	RunID        string `json:"runId,omitempty"`
	Operation    string `json:"operation,omitempty"`
}

// Rotation is the password rotation that follows a break-glass login.
type Rotation struct {
	Status    string `json:"status"`
	RotatedAt string `json:"rotatedAt,omitempty"`
}

// Alert is one BreakGlassAlert. It never holds a password.
type Alert struct {
	ID             string        `json:"id"`
	Time           string        `json:"time"`
	Operator       AlertOperator `json:"operator"`
	Account        string        `json:"account"`
	Address        string        `json:"address,omitempty"`
	Expected       bool          `json:"expected"`
	AuditEventID   string        `json:"auditEventId,omitempty"`
	Rotation       Rotation      `json:"rotation"`
	RotationJob    string        `json:"rotationJob,omitempty"`
	AcknowledgedBy string        `json:"acknowledgedBy,omitempty"`
	AcknowledgedAt string        `json:"acknowledgedAt,omitempty"`
}

// rotationJobs are the jobs that rotate each account's password.
var rotationJobs = map[string]string{
	AccountHarborAdmin:        "rotate-harbor-admin",
	AccountKeycloakBreakGlass: "rotate-keycloak-break-glass",
}

// NewAlert returns a raised alert of an account. A deployer/unverified-identity
// alert is never expected and has no password to rotate.
func NewAlert(account string, at time.Time, expected bool) Alert {
	a := Alert{ID: NewID(at), Time: at.UTC().Format(time.RFC3339), Account: account, Expected: expected,
		Rotation: Rotation{Status: RotationPending}, RotationJob: rotationJobs[account]}
	if account == AccountUnverifiedIdentity {
		a.Expected = false
		a.Rotation.Status = RotationNotApplicable
	}
	return a
}

// State returns the alert's state in the state machine of the data model.
func (a Alert) State() string {
	switch {
	case a.AcknowledgedAt != "":
		return StateClosed
	case a.Rotation.Status == RotationFailed:
		return StateRotationFailed
	case a.Rotation.Status == RotationNotApplicable:
		return StateOpen
	case a.Rotation.Status == RotationDone && a.Expected:
		return StateClosed
	case a.Rotation.Status == RotationDone:
		return StateOpen
	default:
		return StateRaised
	}
}

// MarkRotated records the rotation of the account's password.
func (a *Alert) MarkRotated(at time.Time) {
	if a.Rotation.Status == RotationNotApplicable {
		return
	}
	a.Rotation = Rotation{Status: RotationDone, RotatedAt: at.UTC().Format(time.RFC3339)}
}

// MarkRotationFailed records a failed rotation.
func (a *Alert) MarkRotationFailed() {
	if a.Rotation.Status == RotationNotApplicable {
		return
	}
	a.Rotation = Rotation{Status: RotationFailed}
}

// Acknowledge closes an alert. Only a verified officina-admin may
// acknowledge, and a raised or failed rotation cannot be acknowledged away.
func (a *Alert) Acknowledge(by Operator, roles []string, at time.Time) error {
	if !by.Verified {
		return errors.New("an alert is acknowledged only by a verified operator")
	}
	if !slices.Contains(roles, adminRole) {
		return fmt.Errorf("an alert is acknowledged only by %s", adminRole)
	}
	if s := a.State(); s != StateOpen {
		return fmt.Errorf("alert %s is %s, not open", a.ID, s)
	}
	a.AcknowledgedBy, a.AcknowledgedAt = by.Username, at.UTC().Format(time.RFC3339)
	return nil
}

// Unacknowledged returns the unexpected uses that no verified administrator
// has acknowledged yet, whatever their rotation. plan, apply and smoke list
// them.
func Unacknowledged(alerts []Alert) []Alert {
	var out []Alert
	for _, a := range alerts {
		if !a.Expected && a.AcknowledgedAt == "" {
			out = append(out, a)
		}
	}
	return out
}

// Outstanding returns the alerts that keep smoke.audit red: unacknowledged
// unexpected uses and failed rotations.
func Outstanding(alerts []Alert) []Alert {
	var out []Alert
	for _, a := range alerts {
		if (!a.Expected && a.AcknowledgedAt == "") || a.State() == StateRotationFailed {
			out = append(out, a)
		}
	}
	return out
}

// Alerts keeps the alerts in the cluster.
type Alerts struct {
	Kube kubernetes.Interface
}

func eventReason(account string) string {
	if account == AccountUnverifiedIdentity {
		return "UnverifiedIdentityRun"
	}
	return "BreakGlassLogin"
}

// Raise writes a Warning Event and the alert's ConfigMap entry.
func (s Alerts) Raise(ctx context.Context, a Alert) error {
	if err := s.Update(ctx, a); err != nil {
		return err
	}
	at, err := time.Parse(time.RFC3339, a.Time)
	if err != nil {
		at = time.Now()
	}
	msg := fmt.Sprintf("break-glass alert %s: account %s", a.ID, a.Account)
	if a.Operator.Reason != "" {
		msg += ", reason: " + a.Operator.Reason
	}
	ev := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Name: "break-glass-" + strings.ToLower(a.ID), Namespace: AlertsNamespace},
		InvolvedObject: corev1.ObjectReference{Kind: "ConfigMap", Namespace: AlertsNamespace, Name: AlertsConfigMap, APIVersion: "v1"},
		Reason:         eventReason(a.Account),
		Message:        msg,
		Type:           corev1.EventTypeWarning,
		Source:         corev1.EventSource{Component: "officina-bootloader"},
		FirstTimestamp: metav1.NewTime(at),
		LastTimestamp:  metav1.NewTime(at),
		Count:          1,
	}
	_, err = s.Kube.CoreV1().Events(AlertsNamespace).Create(ctx, ev, metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		return nil
	}
	return err
}

// Update stores the alert's current state in the ConfigMap entry.
func (s Alerts) Update(ctx context.Context, a Alert) error {
	data, err := json.Marshal(a)
	if err != nil {
		return err
	}
	cms := s.Kube.CoreV1().ConfigMaps(AlertsNamespace)
	cm, err := cms.Get(ctx, AlertsConfigMap, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		_, err = cms.Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: AlertsConfigMap, Namespace: AlertsNamespace},
			Data:       map[string]string{a.ID: string(data)},
		}, metav1.CreateOptions{})
		return err
	}
	if err != nil {
		return err
	}
	if cm.Data == nil {
		cm.Data = map[string]string{}
	}
	cm.Data[a.ID] = string(data)
	_, err = cms.Update(ctx, cm, metav1.UpdateOptions{})
	return err
}

// List returns every alert, oldest first.
func (s Alerts) List(ctx context.Context) ([]Alert, error) {
	cm, err := s.Kube.CoreV1().ConfigMaps(AlertsNamespace).Get(ctx, AlertsConfigMap, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]Alert, 0, len(cm.Data))
	for id, v := range cm.Data {
		var a Alert
		if err := json.Unmarshal([]byte(v), &a); err != nil {
			return nil, fmt.Errorf("alert %s: %w", id, err)
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// SpoolAlert keeps an alert on the state volume (mode 0600) while the
// cluster cannot be reached.
func SpoolAlert(stateDir string, a Alert) error {
	dir := filepath.Join(stateDir, AlertSpoolDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, a.ID+".json"), data)
}

// SpooledAlerts returns the alerts kept on the state volume.
func SpooledAlerts(stateDir string) ([]Alert, error) {
	dir := filepath.Join(stateDir, AlertSpoolDir)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Alert
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name())) //nolint:gosec // the deployer's own spool
		if err != nil {
			return nil, err
		}
		var a Alert
		if err := json.Unmarshal(data, &a); err != nil {
			return nil, fmt.Errorf("spooled alert %s: %w", e.Name(), err)
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// RaiseSpooled raises every spooled alert and removes it from the spool.
func RaiseSpooled(ctx context.Context, s Alerts, stateDir string) (int, error) {
	spooled, err := SpooledAlerts(stateDir)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, a := range spooled {
		if err := s.Raise(ctx, a); err != nil {
			return n, err
		}
		if err := os.Remove(filepath.Join(stateDir, AlertSpoolDir, a.ID+".json")); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
