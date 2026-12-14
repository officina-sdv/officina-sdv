// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
)

// Headings of the two share sets in the hand-over file and on the terminal.
const (
	unsealHeading   = "== unseal-key shares =="
	recoveryHeading = "== recovery shares =="
)

func unsealText(runID string, shares []Share) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Officina SDV first-install hand-over, run %s\n\n", runID)
	b.WriteString("Two share sets belong to this hand-over. Any three shares of a set are enough; two are not.\n")
	b.WriteString("Keep the sets apart and give each share to a different person.\n\n")
	b.WriteString(unsealHeading + "\n")
	b.WriteString("Rebuild the static unseal key with recover-unseal-key.\n")
	for _, s := range shares {
		b.WriteString(s.String() + "\n")
	}
	return b.String()
}

func recoveryText(shares []Share) string {
	var b strings.Builder
	b.WriteString("\n" + recoveryHeading + "\n")
	b.WriteString("Generate a new root token of the secret store with generate-root.\n")
	for _, s := range shares {
		b.WriteString(s.String() + "\n")
	}
	return b.String()
}

// WriteUnsealShares splits a freshly generated static unseal key in memory
// into the unseal-key shares, writes and fsyncs them to the run's hand-over
// file (mode 0600, never overwriting a file) and shows them once on term. It
// runs before the key is placed on any server, so an interrupted run never
// loses the shares. The key itself is written nowhere.
func WriteUnsealShares(stateDir, runID string, key []byte, term io.Writer) (string, error) {
	shares, err := SplitUnsealKey(key)
	if err != nil {
		return "", err
	}
	path := HandoverPath(stateDir, runID)
	text := unsealText(runID, shares)
	if err := writeSynced(path, []byte(text), false); err != nil {
		return "", fmt.Errorf("write the unseal-key shares: %w", err)
	}
	if term != nil {
		fmt.Fprint(term, text)
		fmt.Fprintf(term, "\nThe unseal-key shares above are also in %s (mode 0600); the recovery shares follow after the secret store is initialised.\n", path)
	}
	return path, nil
}

// FindUnsealShares returns the first hand-over file that holds at least
// ShareThreshold unseal-key shares, and those shares; "" when none does.
func FindUnsealShares(stateDir string) (string, []Share, error) {
	files, err := handoverFiles(stateDir)
	if err != nil {
		return "", nil, err
	}
	for _, f := range files {
		data, err := os.ReadFile(f) //nolint:gosec // hand-over file on the state volume
		if err != nil {
			return "", nil, err
		}
		var shares []Share
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() {
			if s, err := ParseShare(sc.Text()); err == nil && s.Set == UnsealKeySet {
				shares = append(shares, s)
			}
		}
		if len(shares) >= ShareThreshold {
			return f, shares, nil
		}
	}
	return "", nil, nil
}
