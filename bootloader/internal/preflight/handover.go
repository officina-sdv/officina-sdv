// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package preflight

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// HandoverDir is the directory of hand-over files below the state volume.
const HandoverDir = "handover"

// NameHandoverPresent names the warning about a hand-over file left behind.
const NameHandoverPresent = "handover.present"

// HandoverWarnings returns one handover.present warning per file left under
// the state volume's handover directory. It only lists the directory.
func HandoverWarnings(stateDir string) ([]Warning, error) {
	if stateDir == "" {
		return nil, nil
	}
	dir := filepath.Join(stateDir, HandoverDir)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	out := make([]Warning, 0, len(names))
	for _, n := range names {
		p := filepath.Join(dir, n)
		out = append(out, Warning{Name: NameHandoverPresent, Message: HandoverMessage(p)})
	}
	return out, nil
}

// HandoverMessage is the warning text for a hand-over file.
func HandoverMessage(path string) string {
	return "hand-over file " + path + " is still on the state volume; move it offline and delete it"
}
