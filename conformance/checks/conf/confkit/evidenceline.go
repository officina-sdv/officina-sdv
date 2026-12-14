// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package confkit

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// States of an evidence-record line of apply.
const (
	EvidenceUploading = "uploading"
	EvidenceStored    = "stored"
	EvidencePending   = "pending"
)

// evidencePrefix starts every evidence-record line, and no other line.
const evidencePrefix = "evidence record "

// EvidenceLine is one evidence-record line of apply:
// "evidence record <runId> <state>[-late] <key or pending file>".
type EvidenceLine struct {
	RunID string `json:"runId"`
	State string `json:"state"`
	// Late marks a pending record of an earlier run.
	Late bool `json:"late"`
	// Key is the object key in the evidence bucket (uploading, stored).
	Key string `json:"key,omitempty"`
	// Path is the pending file on the state volume (pending).
	Path string `json:"path,omitempty"`
}

func parseEvidenceLine(line string) (EvidenceLine, bool) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(line), evidencePrefix)
	if !ok {
		return EvidenceLine{}, false
	}
	f := strings.Fields(rest)
	if len(f) != 3 {
		return EvidenceLine{}, false
	}
	state, late := strings.CutSuffix(f[1], "-late")
	l := EvidenceLine{RunID: f[0], State: state, Late: late}
	switch state {
	case EvidenceUploading, EvidenceStored:
		l.Key = f[2]
	case EvidencePending:
		l.Path = f[2]
	default:
		return EvidenceLine{}, false
	}
	return l, true
}

// EvidenceLines returns the evidence-record lines of a deployer output, in
// order; every other line is ignored.
func EvidenceLines(output []byte) []EvidenceLine {
	var out []EvidenceLine
	sc := bufio.NewScanner(bytes.NewReader(output))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		if l, ok := parseEvidenceLine(sc.Text()); ok {
			out = append(out, l)
		}
	}
	return out
}

// RunEvidence returns the last stored or pending line of the run's own
// record (not a late one).
func RunEvidence(output []byte) (EvidenceLine, bool) {
	var found EvidenceLine
	ok := false
	for _, l := range EvidenceLines(output) {
		if !l.Late && (l.State == EvidenceStored || l.State == EvidencePending) {
			found, ok = l, true
		}
	}
	return found, ok
}

// IsEvidenceUploading reports whether a line announces the upload of the
// run's own record, the moment after the smoke suite and before the upload.
func IsEvidenceUploading(line string) bool {
	l, ok := parseEvidenceLine(line)
	return ok && !l.Late && l.State == EvidenceUploading
}

// RunRecord returns the record of the apply whose result is given: the one
// its evidence-record lines name (stored, or pending on the state volume),
// otherwise the newest record started at or after since.
func (l *Lab) RunRecord(ctx context.Context, res labkit.DeployerResult, since time.Time) (*RecordInfo, error) {
	line, ok := RunEvidence(append(append([]byte{}, res.Stderr...), res.Stdout...))
	if !ok {
		return l.NewestRecord(ctx, since)
	}
	if line.State == EvidencePending {
		data, err := os.ReadFile(l.hostPath(line.Path)) //nolint:gosec // the pending file the deployer named on the state volume
		if err != nil {
			return nil, err
		}
		r, err := ParseRecord(line.Path, data)
		if err != nil {
			return nil, err
		}
		r.Pending = true
		return r, nil
	}
	s3, err := l.Reader(ctx)
	if err != nil {
		return nil, err
	}
	obj, err := s3.Get(ctx, labkit.EvidenceBucket, line.Key, "")
	if err != nil {
		return nil, err
	}
	return ParseRecord(line.Key, obj.Body)
}

// containerState is the state volume's path inside the deployer container.
const containerState = "/var/lib/officina-bootloader/"

// hostPath maps a path on the deployer's state volume, as the deployer prints
// it, to the lab's state directory on the deployer host.
func (l *Lab) hostPath(p string) string {
	if rel, ok := strings.CutPrefix(p, containerState); ok {
		return filepath.Join(l.StateDir(), filepath.FromSlash(rel))
	}
	return p
}
