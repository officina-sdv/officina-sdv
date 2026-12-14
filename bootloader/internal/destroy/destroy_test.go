// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package destroy_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/destroy"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/evidence"
)

type exitCoder interface{ ExitCode() int }

func code(t *testing.T, err error) int {
	t.Helper()
	var c exitCoder
	if !errors.As(err, &c) {
		t.Fatalf("error %v carries no exit status", err)
	}
	return c.ExitCode()
}

// recorder plays every step of a destroy and records the order.
type recorder struct {
	calls      []string
	pendingErr error
	missing    []string
	resetErr   error
}

func (r *recorder) steps() destroy.Steps {
	return destroy.Steps{
		UploadPending: func(context.Context) error { r.calls = append(r.calls, "upload-pending"); return r.pendingErr },
		Export: func(context.Context) (evidence.ExportResult, error) {
			r.calls = append(r.calls, "export")
			return evidence.ExportResult{Root: "officina-export-lab1-01RUN"}, nil
		},
		Verify: func(context.Context, evidence.ExportResult) (evidence.Verification, error) {
			r.calls = append(r.calls, "verify")
			return evidence.Verification{VerifiedAt: "2026-11-01T12:00:00Z", Missing: r.missing, Mismatched: []string{}}, nil
		},
		AppendEvent: func(context.Context, evidence.ExportResult) error { r.calls = append(r.calls, "event"); return nil },
		Reset:       func(context.Context) error { r.calls = append(r.calls, "reset"); return r.resetErr },
		DeleteInstallState: func() error {
			r.calls = append(r.calls, "delete-install-state")
			return nil
		},
	}
}

func request() destroy.Request {
	return destroy.Request{LabName: "lab1", ConfirmLab: "lab1", ExportTo: "/export"}
}

// The confirmation flags come first: nothing happens without them.
func TestDestroyNeedsItsConfirmation(t *testing.T) {
	for name, req := range map[string]destroy.Request{
		"no export target": {LabName: "lab1", ConfirmLab: "lab1"},
		"no confirmation":  {LabName: "lab1", ExportTo: "/export"},
		"wrong lab":        {LabName: "lab1", ConfirmLab: "lab2", ExportTo: "/export"},
	} {
		t.Run(name, func(t *testing.T) {
			r := &recorder{}
			_, err := destroy.Run(context.Background(), req, r.steps())
			if code(t, err) != destroy.ExitRefused || len(r.calls) != 0 {
				t.Errorf("exit %v, calls %v", err, r.calls)
			}
		})
	}
}

// A complete run: pending records, export, verification, the destroy event
// in the export, the reset, and the installation record deleted last.
func TestDestroyOrder(t *testing.T) {
	r := &recorder{}
	rep, err := destroy.Run(context.Background(), request(), r.steps())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"upload-pending", "export", "verify", "event", "reset", "delete-install-state"}
	if !slices.Equal(r.calls, want) || rep.Export.Root != "officina-export-lab1-01RUN" {
		t.Errorf("calls %v, report %+v", r.calls, rep)
	}
}

// A pending record that cannot be uploaded stops the destroy before the
// export, naming the record.
func TestDestroyPendingRecordNotUploaded(t *testing.T) {
	r := &recorder{pendingErr: &evidence.PendingError{Path: "/var/lib/officina-bootloader/pending-upload/01OLD.json", Err: errors.New("bucket unreachable")}}
	_, err := destroy.Run(context.Background(), request(), r.steps())
	if code(t, err) != destroy.ExitRefused || !strings.Contains(err.Error(), "01OLD") {
		t.Fatalf("err %v", err)
	}
	if !slices.Equal(r.calls, []string{"upload-pending"}) {
		t.Errorf("calls %v", r.calls)
	}
}

// An incomplete export lists what is missing and wipes nothing.
func TestDestroyIncompleteExport(t *testing.T) {
	r := &recorder{missing: []string{"officina-evidence/records/lab1/2026/10/01X.json@v1"}}
	_, err := destroy.Run(context.Background(), request(), r.steps())
	if code(t, err) != destroy.ExitRefused || !strings.Contains(err.Error(), "01X.json@v1") {
		t.Fatalf("err %v", err)
	}
	if slices.Contains(r.calls, "reset") || slices.Contains(r.calls, "delete-install-state") || slices.Contains(r.calls, "event") {
		t.Errorf("calls %v", r.calls)
	}
}

// A failed reset keeps the installation record, so the next plan does not
// start a new install cycle.
func TestDestroyFailedResetKeepsTheInstallState(t *testing.T) {
	r := &recorder{resetErr: errors.New("server unreachable")}
	if _, err := destroy.Run(context.Background(), request(), r.steps()); err == nil {
		t.Fatal("no error")
	}
	if slices.Contains(r.calls, "delete-install-state") {
		t.Errorf("calls %v", r.calls)
	}
}

func writeSecret(t *testing.T, root, rel, body string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

const credsBody = "endpoint: https://archive.example.org\naccessKeyId: AKIDARCHIVE\nsecretAccessKey: archive-secret-value-123\n"

// The export target and its credentials: an s3:// target needs a mounted
// credentials file under /run/secrets/officina/ with mode 0600 or narrower;
// a directory target takes none. Every refusal is exit 2, with no change and
// without the file's content.
func TestExportTarget(t *testing.T) {
	root := t.TempDir()
	writeSecret(t, root, "run/secrets/officina/archive.yaml", credsBody, 0o600)
	writeSecret(t, root, "run/secrets/officina/open.yaml", credsBody, 0o644)
	writeSecret(t, root, "etc/officina/archive.yaml", credsBody, 0o600)

	tgt, err := destroy.ParseTarget(root, "s3://lab-archive/exports", "/run/secrets/officina/archive.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if tgt.Bucket != "lab-archive" || tgt.Prefix != "exports" || tgt.Credentials.Endpoint != "https://archive.example.org" ||
		tgt.Credentials.AccessKeyID != "AKIDARCHIVE" || tgt.Credentials.SecretAccessKey != "archive-secret-value-123" {
		t.Errorf("target %+v", tgt.Bucket)
	}
	if strings.Contains(tgt.String(), "archive-secret-value-123") {
		t.Error("the target prints its secret key")
	}
	if d, err := destroy.ParseTarget(root, "/export", ""); err != nil || d.Dir != filepath.Join(root, "export") {
		t.Errorf("directory target %+v, err %v", d, err)
	}

	for name, args := range map[string][2]string{
		"s3 without credentials":     {"s3://lab-archive/exports", ""},
		"credentials for a dir":      {"/export", "/run/secrets/officina/archive.yaml"},
		"credentials outside":        {"s3://lab-archive/exports", "/etc/officina/archive.yaml"},
		"credentials too open":       {"s3://lab-archive/exports", "/run/secrets/officina/open.yaml"},
		"credentials missing":        {"s3://lab-archive/exports", "/run/secrets/officina/none.yaml"},
		"s3 target without a bucket": {"s3://", "/run/secrets/officina/archive.yaml"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := destroy.ParseTarget(root, args[0], args[1])
			if code(t, err) != destroy.ExitFlags {
				t.Errorf("err %v", err)
			}
			if strings.Contains(err.Error(), "archive-secret-value-123") {
				t.Error("the error shows the secret key")
			}
		})
	}
}

// The reset playbook uninstalls RKE2, removes the lab's directories and the
// unseal key, and wipes the officina-ceph partition without touching the
// partition table.
func TestResetPlaybook(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join("../../ansible", p)) //nolint:gosec // repository file
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	play := read("reset.yml")
	role := read("roles/ceph_partition_reset/tasks/main.yml")
	all := play + role
	for _, want := range []string{"rke2-uninstall.sh", "rke2-agent-uninstall.sh", "/var/lib/rancher", "/var/lib/rook", "/var/lib/officina",
		"ceph_partition_reset", "wipefs", "sgdisk --zap-all", "dd if=/dev/zero", "PARTLABEL=officina-ceph"} {
		if want == "sgdisk --zap-all" {
			if strings.Contains(all, want) {
				t.Errorf("the reset zaps the partition table (%s)", want)
			}
			continue
		}
		if !strings.Contains(all, want) {
			t.Errorf("the reset lacks %q", want)
		}
	}
}
