// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/s3sts"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/schemas"
)

// PendingDir holds the records not stored yet, on the state volume.
const PendingDir = "pending-upload"

// ExitPending is the exit status of a run whose evidence was not stored.
const ExitPending = 6

// PendingError reports a record kept as a pending-upload file.
type PendingError struct {
	Path string
	Err  error
}

func (e *PendingError) Error() string {
	return fmt.Sprintf("evidence record not stored, kept pending at %s: %v", e.Path, e.Err)
}

func (e *PendingError) Unwrap() error { return e.Err }

// ExitCode is the deployer's exit status for a pending record.
func (e *PendingError) ExitCode() int { return ExitPending }

func pendingPath(stateDir, runID string) string {
	return filepath.Join(stateDir, PendingDir, runID+".json")
}

// writePending writes a record to the state volume, readable by its owner
// only, through a temporary file and a rename.
func writePending(stateDir, runID string, data []byte) (string, error) {
	if stateDir == "" {
		return "", errors.New("no state directory")
	}
	dir := filepath.Join(stateDir, PendingDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := pendingPath(stateDir, runID)
	tmp, err := os.CreateTemp(dir, "."+runID+"-*")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	return path, os.Rename(tmp.Name(), path)
}

func removePending(stateDir, runID string) error {
	if stateDir == "" {
		return nil
	}
	err := os.Remove(pendingPath(stateDir, runID))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Pending lists the pending-upload files, oldest run first.
func Pending(stateDir string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(stateDir, PendingDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".json") && !strings.HasPrefix(e.Name(), ".") {
			out = append(out, filepath.Join(stateDir, PendingDir, e.Name()))
		}
	}
	sort.Strings(out)
	return out, nil
}

// lateBody marks a pending record as uploaded late and changes nothing else.
func lateBody(data []byte) (key string, body []byte, err error) {
	r, err := Parse(data)
	if err != nil {
		return "", nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", nil, err
	}
	h, _ := doc["header"].(map[string]any)
	if h == nil {
		return "", nil, errors.New("record without a header")
	}
	h["uploadedLate"] = true
	body, err = json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", nil, err
	}
	if err := schemas.ValidateJSON("evidence-record", body); err != nil {
		return "", nil, err
	}
	return r.ObjectKey(), body, nil
}

// UploadPending stores every pending record under its original run ID with
// uploadedLate set, and removes each stored file. It stops at the first
// record the bucket does not accept and returns the keys stored so far; the
// rest stay pending. It is called only by apply and destroy.
func (u *Uploader) UploadPending(ctx context.Context) ([]string, error) {
	files, err := Pending(u.StateDir)
	if err != nil {
		return nil, err
	}
	stored := []string{}
	keep := func(i int) {
		for _, rest := range files[i:] {
			u.notify(strings.TrimSuffix(filepath.Base(rest), ".json"), "pending-late", rest)
		}
	}
	if len(files) == 0 {
		return stored, nil
	}
	if err := u.Reachable(ctx); err != nil {
		keep(0)
		if errors.Is(err, s3sts.ErrUnavailable) {
			return stored, &PendingError{Path: files[0], Err: err}
		}
		return stored, err
	}
	for i, f := range files {
		runID := strings.TrimSuffix(filepath.Base(f), ".json")
		data, err := os.ReadFile(f) //nolint:gosec // a file of the deployer's own pending directory
		if err != nil {
			keep(i)
			return stored, err
		}
		key, body, err := lateBody(data)
		if err != nil {
			keep(i)
			return stored, fmt.Errorf("pending record %s: %w", filepath.Base(f), err)
		}
		u.notify(runID, "uploading-late", key)
		err = u.put(ctx, key, body)
		if err != nil && !errors.Is(err, ErrAlreadyStored) {
			keep(i)
			if errors.Is(err, s3sts.ErrUnavailable) {
				return stored, &PendingError{Path: f, Err: err}
			}
			return stored, fmt.Errorf("pending record %s: %w", filepath.Base(f), err)
		}
		// Stored now, or by an earlier attempt that did not remove the file.
		if err := os.Remove(f); err != nil {
			return stored, err
		}
		u.notify(runID, "stored-late", key)
		stored = append(stored, key)
	}
	return stored, nil
}
