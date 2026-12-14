// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// SpoolDir is the spool of audit batches below the state volume. A batch
// stays here until it is stored in the audit bucket.
const SpoolDir = "audit-spool"

const batchSuffix = ".ndjson"

// SpooledError reports that a batch could not be stored and was kept in the
// spool at Path.
type SpooledError struct {
	Path string
	Err  error
}

func (e *SpooledError) Error() string {
	return fmt.Sprintf("audit events kept in %s: %v", e.Path, e.Err)
}

func (e *SpooledError) Unwrap() error { return e.Err }

// Batch is one spooled batch of events.
type Batch struct {
	// ID is the batch ULID, which is also the file name without suffix.
	ID   string
	Path string
	Data []byte
}

// Spool writes events as one new batch into the spool of stateDir and returns
// the batch. The file is written atomically with mode 0600.
func Spool(stateDir string, events []Event, now time.Time) (*Batch, error) {
	data, err := EncodeBatch(events)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(stateDir, SpoolDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	id := NewID(now)
	path := filepath.Join(dir, id+batchSuffix)
	if err := writeAtomic(path, data); err != nil {
		return nil, err
	}
	return &Batch{ID: id, Path: path, Data: data}, nil
}

// Spooled returns the spooled batches of stateDir, oldest first.
func Spooled(stateDir string) ([]Batch, error) {
	dir := filepath.Join(stateDir, SpoolDir)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Batch
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), batchSuffix)
		if !ok || !e.Type().IsRegular() {
			continue
		}
		p := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(p) //nolint:gosec // the deployer's own spool
		if err != nil {
			return nil, err
		}
		out = append(out, Batch{ID: id, Path: p, Data: data})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Remove deletes a batch from the spool once it is stored.
func (b Batch) Remove() error {
	err := os.Remove(b.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func writeAtomic(path string, data []byte) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
