// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/buildinfo"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/destroy"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/evidence"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/s3sts"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

// errNoExportReader means the run cannot reach the object store as
// export-reader (before the evidence bucket exists).
var errNoExportReader = errors.New("the object store cannot be read as export-reader")

// roleSource is a credential source of one object store role.
type roleSource struct {
	s    *session
	role string
}

func (r roleSource) Retrieve(ctx context.Context) (s3sts.Credentials, error) {
	if r.s.d.s3RoleCredentials == nil {
		return s3sts.Credentials{}, errNoExportReader
	}
	c, err := r.s.d.s3RoleCredentials(ctx, r.role)
	if err != nil {
		return s3sts.Credentials{}, err
	}
	return s3Source{get: func(context.Context) (s3Credentials, error) { return c, nil }, now: r.s.d.now}.Retrieve(ctx)
}

// exportTarget returns the export target of a parsed --export-to; the
// target's own credentials are valid until expires for the client.
func exportTarget(t destroy.Target, expires time.Time) evidence.ExportTarget {
	if t.Dir != "" {
		return evidence.DirTarget{Root: t.Dir}
	}
	creds := t.Credentials
	return &evidence.S3Target{Bucket: t.Bucket, Prefix: t.Prefix, Client: &s3sts.Client{Endpoint: creds.Endpoint,
		Credentials: staticCredentials{s3sts.Credentials{AccessKeyID: creds.AccessKeyID, SecretAccessKey: creds.SecretAccessKey, Expiration: expires}}}}
}

// staticCredentials are the export target's own long-lived credentials.
type staticCredentials struct{ c s3sts.Credentials }

func (s staticCredentials) Retrieve(context.Context) (s3sts.Credentials, error) { return s.c, nil }

// runDestroy exports the evidence, verifies the export and only then resets
// the lab.
func runDestroy(ctx context.Context, d deps, g *globals, self buildinfo.Identity) error {
	df := g.destroy
	if df == nil {
		df = &destroyFlags{}
	}
	s, err := startSession(ctx, d, g, self, "destroy")
	if err != nil {
		return err
	}
	req := destroy.Request{LabName: s.cfg.Lab.Name, ConfirmLab: df.confirmLab, ExportTo: df.exportTo, ExportCredentials: df.exportCredentials}
	if req.ConfirmLab != req.LabName {
		_, err := destroy.Run(ctx, req, destroy.Steps{})
		return asExit(err, "destroy-refused")
	}
	target, err := destroy.ParseTarget(s.d.fsRoot, df.exportTo, df.exportCredentials)
	if err != nil {
		return asExit(err, "invalid-flags")
	}
	var rep destroy.Report
	err = s.withLock(ctx, func(ctx context.Context) error {
		out := exportTarget(target, s.d.now().Add(s3sts.MaxDuration))
		ex := &evidence.Exporter{
			Source: &evidence.StoreSource{Client: &s3sts.Client{Endpoint: s.d.s3Endpoint, Credentials: roleSource{s: s, role: evidence.ReaderRole}, HTTPClient: s.d.s3HTTP, Now: s.d.now}},
			Target: out,
			Lab:    s.cfg.Lab.Name, RunID: s.runID, Operator: s.operator.Username, SigningPublicKey: s.signingKey, Now: s.d.now,
		}
		installState := stages.NewInstallStateStore(s.d.stateDir, s.d.now)
		var recorded *stages.VerifiedExport
		var err error
		rep, err = destroy.Run(ctx, req, destroy.Steps{
			UploadPending: s.uploadPendingBeforeExport,
			Export:        ex.Export,
			Verify:        ex.Verify,
			AppendEvent: func(_ context.Context, res evidence.ExportResult) error {
				ev := s.run.Action(s.d.now(), "deployer.destroy", audit.ResultSuccess, map[string]any{"export": res.Root, "target": target.String()})
				line, err := json.Marshal(ev)
				if err != nil {
					return err
				}
				return ex.AppendDestroyEvent(res, append(line, '\n'))
			},
			Reset: func(ctx context.Context) error {
				if s.d.reset == nil {
					return errors.New("no lab reset is wired")
				}
				return s.d.reset(ctx)
			},
			DeleteInstallState: s.destroyStateDelete(installState),
			// A destroy repeated after a failed reset reuses the export the
			// installation record names for this target while it verifies.
			PreviousExport: func(context.Context) (string, bool) {
				st, ok, err := installState.Load()
				if err != nil || !ok || st.LabName != s.cfg.Lab.Name || st.VerifiedExport == nil || st.VerifiedExport.Target != target.String() {
					return "", false
				}
				recorded = st.VerifiedExport
				return recorded.Root, true
			},
			CheckExport: func(ctx context.Context, root string) error {
				return evidence.CheckExport(ctx, out, root, recorded.ManifestSha256)
			},
			RecordExport: func(ctx context.Context, res evidence.ExportResult) error {
				sum, err := evidence.ManifestSha256(ctx, out, res.Root)
				if err != nil {
					return err
				}
				return installState.MarkExported(s.cfg.Lab.Name, stages.VerifiedExport{Target: target.String(), Root: res.Root, ManifestSha256: sum})
			},
		})
		return err
	})
	if rep.NotReused != "" && err == nil {
		_, _ = fmt.Fprintf(s.d.stderr, "officina-bootloader: %s; exported again\n", rep.NotReused)
	}
	if err != nil {
		return asExit(err, "destroy-failed")
	}
	if rep.Reused {
		_, _ = fmt.Fprintf(s.d.stdout, "export %s reused (manifest verified); the lab is reset\n", filepath.ToSlash(rep.Export.Root))
		return nil
	}
	_, _ = fmt.Fprintf(s.d.stdout, "export %s verified (%d object versions); the lab is reset\n",
		filepath.ToSlash(rep.Export.Root), len(rep.Export.Versions))
	return nil
}

// uploadPendingBeforeExport stores every pending evidence record, marked
// late, so that the export contains it.
func (s *session) uploadPendingBeforeExport(ctx context.Context) error {
	up := s.evidenceUploader()
	pending, err := evidence.Pending(s.d.stateDir)
	if err != nil {
		return err
	}
	if len(pending) == 0 {
		return nil
	}
	if up == nil {
		return &evidence.PendingError{Path: pending[0], Err: errNoExportReader}
	}
	if _, err := up.UploadPending(ctx); err != nil {
		return err
	}
	if left, err := evidence.Pending(s.d.stateDir); err != nil || len(left) > 0 {
		if err == nil {
			err = &evidence.PendingError{Path: left[0], Err: errors.New("still pending after the upload")}
		}
		return err
	}
	return nil
}
