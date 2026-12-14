// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/inventory"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/schemas"
)

// Record kinds and versions.
const (
	APIVersion = "evidence.officina-sdv.github.io/v1alpha1"
	Kind       = "InstallEvidenceRecord"
)

// Outcome results.
const (
	ResultCompleted = "completed"
	ResultAborted   = "aborted"
)

// MaxReason is the longest outcome reason.
const MaxReason = 500

// ErrNoRecord is returned for a run that stopped before stage 1 started:
// such a run changed nothing and leaves no evidence record.
var ErrNoRecord = errors.New("no evidence record: the run stopped before it changed the lab")

var checkName = regexp.MustCompile(`^(smoke|conf|ci)\.[a-z0-9]+(-[a-z0-9]+)*$`)

// SigningKey is the public part of the platform signing key.
type SigningKey struct {
	PublicKeyPEM string
	Fingerprint  string
}

// Operator is who ran the apply.
type Operator struct {
	Username     string `json:"username"`
	Verified     bool   `json:"verified"`
	OSUser       string `json:"osUser,omitempty"`
	DeclaredName string `json:"declaredName,omitempty"`
}

// CheckResult is one smoke check's result, by its public name.
type CheckResult struct {
	Name         string         `json:"name"`
	Suite        string         `json:"suite"`
	Verdict      string         `json:"verdict"`
	StartedAt    time.Time      `json:"startedAt"`
	EndedAt      time.Time      `json:"endedAt"`
	Details      map[string]any `json:"details,omitempty"`
	Observations []string       `json:"observations,omitempty"`
}

// Smoke is the smoke suite's result.
type Smoke struct {
	Verdict string        `json:"verdict"`
	Checks  []CheckResult `json:"checks"`
}

// StageTiming is the start and end of one stage.
type StageTiming struct {
	Name      string    `json:"name"`
	StartedAt time.Time `json:"startedAt"`
	EndedAt   time.Time `json:"endedAt"`
}

// Hardware describes one server.
type Hardware struct {
	Hostname      string `json:"hostname,omitempty"`
	CPUCores      int    `json:"cpuCores,omitempty"`
	MemoryBytes   int64  `json:"memoryBytes,omitempty"`
	DataDiskBytes int64  `json:"dataDiskBytes,omitempty"`
	OS            string `json:"os,omitempty"`
}

// Outcome is how the run ended.
type Outcome struct {
	Result       string `json:"result"`
	StageReached int    `json:"stageReached"`
	ExitCode     int    `json:"exitCode"`
	Reason       string `json:"reason,omitempty"`
}

// Input is everything a record is built from. The deployer image and digest
// come only from the verified Identity.
type Input struct {
	RunID   string
	LabName string
	// Profile and Target are the lab's profile and target (servers or kind).
	Profile     string
	Target      string
	Identity    buildinfo.Identity
	GitRevision string
	// ConfigPath is the lab configuration file; the record holds its SHA-256.
	ConfigPath string
	// SigningKey is nil before stage 3 created the platform signing key.
	SigningKey *SigningKey
	StartedAt  time.Time
	EndedAt    time.Time
	Operator   Operator
	Manifest   *inventory.Manifest
	Smoke      Smoke
	Stages     []StageTiming
	Hardware   []Hardware
	// StateDir holds install-state.json, the source of firstPlanAt.
	StateDir string
	Outcome  Outcome
}

type header struct {
	LabName               string   `json:"labName"`
	Profile               string   `json:"profile"`
	Target                string   `json:"target"`
	DeployerImage         string   `json:"deployerImage"`
	DeployerDigest        string   `json:"deployerDigest"`
	GitRevision           string   `json:"gitRevision"`
	ConfigHash            string   `json:"configHash"`
	SigningPublicKey      string   `json:"signingPublicKey,omitempty"`
	SigningKeyFingerprint string   `json:"signingKeyFingerprint,omitempty"`
	StartedAt             string   `json:"startedAt"`
	EndedAt               string   `json:"endedAt"`
	Operator              Operator `json:"operator"`
	UploadedLate          bool     `json:"uploadedLate"`
}

type timings struct {
	Stages                 []stageTiming `json:"stages"`
	FirstPlanAt            string        `json:"firstPlanAt,omitempty"`
	InstallDurationSeconds *int64        `json:"installDurationSeconds,omitempty"`
	Hardware               []Hardware    `json:"hardware,omitempty"`
}

type stageTiming struct {
	Name      string `json:"name"`
	StartedAt string `json:"startedAt"`
	EndedAt   string `json:"endedAt"`
}

type checkResult struct {
	Name         string         `json:"name"`
	Suite        string         `json:"suite"`
	Verdict      string         `json:"verdict"`
	StartedAt    string         `json:"startedAt"`
	EndedAt      string         `json:"endedAt"`
	Details      map[string]any `json:"details,omitempty"`
	Observations []string       `json:"observations,omitempty"`
}

type smokeDoc struct {
	Verdict string        `json:"verdict"`
	Checks  []checkResult `json:"checks"`
}

type document struct {
	APIVersion string             `json:"apiVersion"`
	Kind       string             `json:"kind"`
	RecordID   string             `json:"recordId"`
	Header     header             `json:"header"`
	Manifest   inventory.Manifest `json:"manifest"`
	Smoke      smokeDoc           `json:"smoke"`
	Timings    timings            `json:"timings"`
	Outcome    Outcome            `json:"outcome"`
}

// Record is an InstallEvidenceRecord. It is built only by Build or read back
// by Parse, and validated against its schema.
type Record struct {
	doc document
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// Build builds and validates the record of a run. A run that stopped before
// stage 1 started returns ErrNoRecord.
func Build(in Input) (*Record, error) {
	if in.Outcome.StageReached < 1 {
		return nil, ErrNoRecord
	}
	if in.Identity.IsZero() {
		return nil, errors.New("evidence record: the deployer identity is not verified")
	}
	switch in.Outcome.Result {
	case ResultCompleted:
		if in.SigningKey == nil {
			return nil, errors.New("evidence record: a completed record needs the platform signing key")
		}
		if in.Outcome.StageReached != 5 {
			return nil, fmt.Errorf("evidence record: a completed record must reach stage 5, not %d", in.Outcome.StageReached)
		}
	case ResultAborted:
		if in.Outcome.Reason == "" || in.Outcome.ExitCode == 0 {
			return nil, errors.New("evidence record: an aborted record needs a reason and a non-zero exit status")
		}
	default:
		return nil, fmt.Errorf("evidence record: unknown result %q", in.Outcome.Result)
	}
	cfg, err := os.ReadFile(in.ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("evidence record: configuration: %w", err)
	}
	sum := sha256.Sum256(cfg)

	d := document{APIVersion: APIVersion, Kind: Kind, RecordID: in.RunID, Outcome: in.Outcome}
	if len(d.Outcome.Reason) > MaxReason {
		d.Outcome.Reason = d.Outcome.Reason[:MaxReason]
	}
	d.Header = header{
		LabName: in.LabName, Profile: in.Profile, Target: in.Target,
		DeployerImage: in.Identity.Image(), DeployerDigest: in.Identity.Digest(),
		GitRevision: in.GitRevision, ConfigHash: "sha256:" + hex.EncodeToString(sum[:]),
		StartedAt: ts(in.StartedAt), EndedAt: ts(in.EndedAt), Operator: in.Operator,
	}
	if in.SigningKey != nil {
		d.Header.SigningPublicKey, d.Header.SigningKeyFingerprint = in.SigningKey.PublicKeyPEM, in.SigningKey.Fingerprint
	}
	if in.Manifest != nil {
		d.Manifest = *in.Manifest
	}
	if d.Manifest.Components == nil {
		d.Manifest.Components = []inventory.Component{}
	}
	if d.Manifest.Running == nil {
		d.Manifest.Running = []inventory.Running{}
	}
	if d.Manifest.Deviations == nil {
		d.Manifest.Deviations = []inventory.Deviation{}
	}
	d.Smoke = smokeDoc{Verdict: in.Smoke.Verdict, Checks: []checkResult{}}
	for _, c := range in.Smoke.Checks {
		if !checkName.MatchString(c.Name) {
			return nil, fmt.Errorf("evidence record: %q is not a public check name", c.Name)
		}
		d.Smoke.Checks = append(d.Smoke.Checks, checkResult{Name: c.Name, Suite: c.Suite, Verdict: c.Verdict,
			StartedAt: ts(c.StartedAt), EndedAt: ts(c.EndedAt), Details: c.Details, Observations: c.Observations})
	}
	if in.Outcome.Result == ResultAborted || d.Smoke.Verdict == "" {
		d.Smoke.Verdict = "fail"
	}
	d.Timings = timings{Stages: []stageTiming{}, Hardware: in.Hardware}
	for _, s := range in.Stages {
		d.Timings.Stages = append(d.Timings.Stages, stageTiming{Name: s.Name, StartedAt: ts(s.StartedAt), EndedAt: ts(s.EndedAt)})
	}
	if first, ok := firstPlanAt(in.StateDir); ok {
		d.Timings.FirstPlanAt = ts(first)
		if in.Outcome.Result == ResultCompleted && in.EndedAt.After(first) {
			secs := int64(in.EndedAt.Sub(first).Seconds())
			d.Timings.InstallDurationSeconds = &secs
		}
	}
	r := &Record{doc: d}
	data, err := r.JSON()
	if err != nil {
		return nil, err
	}
	if err := schemas.ValidateJSON("evidence-record", data); err != nil {
		return nil, fmt.Errorf("evidence record: %w", err)
	}
	return r, nil
}

// firstPlanAt reads the time of the first plan from install-state.json.
func firstPlanAt(stateDir string) (time.Time, bool) {
	if stateDir == "" {
		return time.Time{}, false
	}
	data, err := os.ReadFile(filepath.Join(stateDir, "install-state.json")) //nolint:gosec // fixed name on the state volume
	if err != nil {
		return time.Time{}, false
	}
	var st struct {
		FirstPlanAt *time.Time `json:"firstPlanAt"`
	}
	if json.Unmarshal(data, &st) != nil || st.FirstPlanAt == nil {
		return time.Time{}, false
	}
	return *st.FirstPlanAt, true
}

// Parse reads a record back (a pending-upload file) and validates it.
func Parse(data []byte) (*Record, error) {
	if err := schemas.ValidateJSON("evidence-record", data); err != nil {
		return nil, err
	}
	var d document
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, err
	}
	return &Record{doc: d}, nil
}

// JSON returns the record's JSON document.
func (r *Record) JSON() ([]byte, error) { return json.MarshalIndent(r.doc, "", "  ") }

// RunID returns the run ID, which is the record ID.
func (r *Record) RunID() string { return r.doc.RecordID }

// Outcome returns the record's outcome.
func (r *Record) Outcome() Outcome { return r.doc.Outcome }

// ObjectKey returns records/<lab>/<YYYY>/<MM>/<runId>.json, by the run's start.
func (r *Record) ObjectKey() string {
	t, err := time.Parse(time.RFC3339, r.doc.Header.StartedAt)
	if err != nil {
		t = time.Time{}
	}
	return ObjectKey(r.doc.Header.LabName, r.doc.RecordID, t)
}
