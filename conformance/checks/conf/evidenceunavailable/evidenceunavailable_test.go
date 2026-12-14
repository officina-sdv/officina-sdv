// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package evidenceunavailable

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/conformance/checks"
	"github.com/officina-sdv/officina-sdv/conformance/checks/conf/confkit"
	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
)

// simLab keeps records pending while the store is blocked.
type simLab struct {
	pending      []string
	stored       map[string]bool // run ID -> uploaded late
	keys         []string
	noMarker     bool
	smokeUploads bool // a broken deployer whose smoke uploads pending records
	nextNotLate  bool
	commands     []string
}

func newSim() *simLab { return &simLab{stored: map[string]bool{}} }

func (l *simLab) ApplyBlockingAtEnd(context.Context, string) (labkit.DeployerResult, bool, error) {
	if l.noMarker {
		return labkit.DeployerResult{}, false, nil
	}
	l.pending = append(l.pending, "01M6RUN.json")
	return labkit.DeployerResult{ExitCode: 6}, true, nil
}

func (l *simLab) UnblockStore(context.Context) error { return nil }

func (l *simLab) Run(_ context.Context, _ io.Reader, args ...string) (labkit.DeployerResult, error) {
	l.commands = append(l.commands, args[0])
	upload := args[0] == "apply" || (args[0] == "smoke" && l.smokeUploads)
	if upload {
		for _, p := range l.pending {
			id := strings.TrimSuffix(p, ".json")
			l.stored[id] = !l.nextNotLate
			l.keys = append(l.keys, "records/lab1/2026/11/"+id+".json")
		}
		l.pending = nil
	}
	return labkit.DeployerResult{}, nil
}

func (l *simLab) Pending() ([]string, error) { return append([]string{}, l.pending...), nil }
func (l *simLab) RecordKeys(context.Context) ([]string, error) {
	return append([]string{}, l.keys...), nil
}
func (l *simLab) StoredRecord(_ context.Context, id string) (*confkit.RecordInfo, error) {
	late, ok := l.stored[id]
	if !ok {
		return nil, nil
	}
	return &confkit.RecordInfo{Key: id, UploadedLate: late}, nil
}

func TestPendingRecordUploadedLatePasses(t *testing.T) {
	l := newSim()
	rep, err := Evaluate(context.Background(), l, DefaultMarker)
	if err != nil || rep.Verdict != checks.Pass {
		t.Fatalf("verdict %s, err %v: %v", rep.Verdict, err, rep.Observations)
	}
	if strings.Join(l.commands, ",") != "plan,smoke,versions,apply" {
		t.Errorf("commands = %v", l.commands)
	}
}

func TestEvidenceUnavailableFailures(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*simLab)
		want   string
	}{
		"no marker":     {func(l *simLab) { l.noMarker = true }, "was not blocked"},
		"smoke uploads": {func(l *simLab) { l.smokeUploads = true }, "smoke uploaded or removed the pending record"},
		"not late":      {func(l *simLab) { l.nextNotLate = true }, "uploadedLate: true"},
	} {
		t.Run(name, func(t *testing.T) {
			l := newSim()
			c.change(l)
			rep, err := Evaluate(context.Background(), l, DefaultMarker)
			if err != nil || rep.Verdict != checks.Fail || !strings.Contains(strings.Join(rep.Observations, "\n"), c.want) {
				t.Errorf("verdict %s, err %v, %v, want %q", rep.Verdict, err, rep.Observations, c.want)
			}
		})
	}
}

func TestMarkerIsThisRunsUploadingLine(t *testing.T) {
	if !Matches("evidence record 01M6NEW uploading records/lab1/2026/11/01M6NEW.json", DefaultMarker) {
		t.Error("the uploading line of the run's record is not the marker")
	}
	for _, l := range []string{
		"evidence record 01M6OLD uploading-late records/lab1/2026/10/01M6OLD.json",
		"evidence record 01M6NEW stored records/lab1/2026/11/01M6NEW.json",
		"officina-bootloader: evidence record header written",
	} {
		if Matches(l, DefaultMarker) {
			t.Errorf("%q taken for the marker", l)
		}
	}
	if !Matches("custom marker here", "custom marker") {
		t.Error("a given marker is matched as text")
	}
}

func TestEmptyLabIsAnError(t *testing.T) {
	if res := checks.Execute(context.Background(), Check, &checks.Env{}); res.Verdict != checks.Error {
		t.Errorf("verdict = %s, want error", res.Verdict)
	}
}
