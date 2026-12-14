// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package destroy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/evidence"
)

// Exit statuses of destroy.
const (
	ExitFlags   = 2
	ExitRefused = 4
	exitFailed  = 1
)

// secretsDir is where mounted credentials files live in the container.
const secretsDir = "/run/secrets/officina/"

// Error is a destroy that stopped; nothing after the failed step happened.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

// ExitCode implements the exit status.
func (e *Error) ExitCode() int { return e.Code }

func refused(format string, args ...any) error {
	return &Error{Code: ExitRefused, Msg: fmt.Sprintf(format, args...)}
}

func badFlags(format string, args ...any) error {
	return &Error{Code: ExitFlags, Msg: fmt.Sprintf(format, args...)}
}

// Request is what the operator asked for.
type Request struct {
	LabName           string
	ConfirmLab        string
	ExportTo          string
	ExportCredentials string
}

// Steps are the parts of a destroy, in the order they run.
type Steps struct {
	// UploadPending stores the pending evidence records, marked late; a
	// *evidence.PendingError names a record that stays pending.
	UploadPending func(ctx context.Context) error
	Export        func(ctx context.Context) (evidence.ExportResult, error)
	Verify        func(ctx context.Context, res evidence.ExportResult) (evidence.Verification, error)
	// AppendEvent writes the final destroy audit event into the export.
	AppendEvent func(ctx context.Context, res evidence.ExportResult) error
	// Reset returns every server to its state before the first apply.
	Reset              func(ctx context.Context) error
	DeleteInstallState func() error

	// PreviousExport returns the export root that an earlier destroy of the
	// same installation recorded for the same target, if any (optional).
	PreviousExport func(ctx context.Context) (root string, ok bool)
	// CheckExport checks offline that an earlier export still verifies.
	CheckExport func(ctx context.Context, root string) error
	// RecordExport records the verified, completed export before the
	// reset, so that a destroy repeated after a failed reset finds it.
	RecordExport func(ctx context.Context, res evidence.ExportResult) error
}

// Report is the outcome of a destroy.
type Report struct {
	Export       evidence.ExportResult
	Verification evidence.Verification
	// Reused is set when the export of an earlier destroy was reused.
	Reused bool
	// NotReused says why a recorded earlier export was not reused.
	NotReused string
}

// Run destroys the lab: each step stops the destroy with no further change
// when it fails, and the servers are reset only after the export is
// verified complete.
func Run(ctx context.Context, req Request, s Steps) (Report, error) {
	var rep Report
	switch {
	case req.ExportTo == "":
		return rep, refused("destroy requires --export-to")
	case req.ConfirmLab == "":
		return rep, refused("destroy requires --confirm-lab <lab name>")
	case req.ConfirmLab != req.LabName:
		return rep, refused("--confirm-lab %q does not match the lab name %q; nothing was changed", req.ConfirmLab, req.LabName)
	}
	if s.PreviousExport != nil && s.CheckExport != nil {
		if root, ok := s.PreviousExport(ctx); ok {
			err := s.CheckExport(ctx, root)
			if err == nil {
				rep.Export, rep.Reused = evidence.ExportResult{Root: root}, true
				return rep, reset(ctx, s)
			}
			rep.NotReused = fmt.Sprintf("the export %s of an earlier destroy is not reused: %v", root, err)
		}
	}
	err := exportAndVerify(ctx, s, &rep)
	if err != nil && rep.NotReused != "" {
		err = refused("%s; %v", rep.NotReused, err)
	}
	if err != nil {
		return rep, err
	}
	return rep, reset(ctx, s)
}

// exportAndVerify stores the pending records, exports, verifies, appends
// the destroy event and records the export; nothing is wiped on failure.
func exportAndVerify(ctx context.Context, s Steps, rep *Report) error {
	if err := s.UploadPending(ctx); err != nil {
		var pe *evidence.PendingError
		if errors.As(err, &pe) {
			return refused("the pending evidence record %s could not be stored, so it would be missing from the export; nothing was wiped: %v", pe.Path, pe.Err)
		}
		return refused("pending evidence records could not be stored; nothing was wiped: %v", err)
	}
	res, err := s.Export(ctx)
	if err != nil {
		return refused("the export failed; nothing was wiped: %v", err)
	}
	rep.Export = res
	v, err := s.Verify(ctx, res)
	if err != nil {
		return refused("the export could not be verified; nothing was wiped: %v", err)
	}
	rep.Verification = v
	if !v.Complete() {
		var parts []string
		if len(v.Missing) > 0 {
			parts = append(parts, "missing: "+strings.Join(v.Missing, ", "))
		}
		if len(v.Mismatched) > 0 {
			parts = append(parts, "mismatched: "+strings.Join(v.Mismatched, ", "))
		}
		return refused("the export is incomplete (%s); nothing was wiped", strings.Join(parts, "; "))
	}
	if err := s.AppendEvent(ctx, res); err != nil {
		return refused("the destroy event could not be added to the export; nothing was wiped: %v", err)
	}
	if s.RecordExport != nil {
		if err := s.RecordExport(ctx, res); err != nil {
			return refused("the verified export could not be recorded in the installation record; nothing was wiped: %v", err)
		}
	}
	return nil
}

// reset wipes the servers and then deletes the installation record.
func reset(ctx context.Context, s Steps) error {
	if err := s.Reset(ctx); err != nil {
		return &Error{Code: exitFailed, Msg: "the lab reset failed; run destroy again: " + err.Error()}
	}
	if err := s.DeleteInstallState(); err != nil {
		return &Error{Code: exitFailed, Msg: "the installation record could not be deleted: " + err.Error()}
	}
	return nil
}

// Credentials are the access key, secret key and endpoint of an export
// target; the secret key is never printed.
type Credentials struct {
	Endpoint        string `json:"endpoint"`
	AccessKeyID     string `json:"accessKeyId"`
	SecretAccessKey string `json:"secretAccessKey"`
}

// Target is where the export goes: a directory, or a bucket and prefix of
// another S3-compatible store.
type Target struct {
	Dir         string
	Bucket      string
	Prefix      string
	Credentials Credentials
}

// String names the target without its secret key.
func (t Target) String() string {
	if t.Dir != "" {
		return t.Dir
	}
	return "s3://" + t.Bucket + "/" + t.Prefix + " at " + t.Credentials.Endpoint
}

var bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// ParseTarget checks --export-to and --export-credentials. Paths are inside
// the container; root is the container's file system root. Every refusal is
// exit 2 and never shows the credentials' content.
func ParseTarget(root, exportTo, credentials string) (Target, error) {
	rest, isS3 := strings.CutPrefix(exportTo, "s3://")
	if !isS3 {
		if credentials != "" {
			return Target{}, badFlags("--export-credentials is only accepted for an s3:// export target")
		}
		if !filepath.IsAbs(exportTo) {
			return Target{}, badFlags("--export-to must be an absolute directory or an s3:// URL")
		}
		return Target{Dir: filepath.Join(root, exportTo)}, nil
	}
	bucket, prefix, _ := strings.Cut(rest, "/")
	if !bucketName.MatchString(bucket) {
		return Target{}, badFlags("--export-to %q names no valid bucket", exportTo)
	}
	if credentials == "" {
		return Target{}, badFlags("--export-credentials is required for an s3:// export target")
	}
	if !strings.HasPrefix(credentials, secretsDir) || strings.Contains(credentials, "..") {
		return Target{}, badFlags("--export-credentials must name a file under %s", secretsDir)
	}
	p := filepath.Join(root, credentials)
	fi, err := os.Stat(p)
	if err != nil {
		return Target{}, badFlags("--export-credentials %s cannot be read", credentials)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return Target{}, badFlags("--export-credentials %s must be a regular file with mode 0600 or narrower, it has %04o", credentials, fi.Mode().Perm())
	}
	data, err := os.ReadFile(p) //nolint:gosec // checked mounted secret file
	if err != nil {
		return Target{}, badFlags("--export-credentials %s cannot be read", credentials)
	}
	var c Credentials
	if yaml.Unmarshal(data, &c) != nil || c.Endpoint == "" || c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return Target{}, badFlags("--export-credentials %s must hold endpoint, accessKeyId and secretAccessKey", credentials)
	}
	return Target{Bucket: bucket, Prefix: strings.Trim(prefix, "/"), Credentials: c}, nil
}
