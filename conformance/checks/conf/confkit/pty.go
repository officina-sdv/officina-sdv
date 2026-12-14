// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package confkit

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/officina-sdv/officina-sdv/conformance/checks/labkit"
	"github.com/officina-sdv/officina-sdv/conformance/lab/driver"
)

// PTYArgv wraps a deployer command line so that it runs on a
// pseudo-terminal: script(1) allocates one and relays standard input, and
// the container engine gets -t. Commands that read shares need it.
func PTYArgv(argv []string) []string {
	withTTY := append([]string{argv[0], argv[1], "-t"}, argv[2:]...)
	return []string{"script", "-qec", driver.Quote(withTTY), "/dev/null"}
}

// RunPTY runs a deployer command on a pseudo-terminal, typing input.
func (l *Lab) RunPTY(ctx context.Context, input string, args ...string) (labkit.DeployerResult, error) {
	d := *l.Deployer
	argv := PTYArgv(d.Argv(append(append([]string{}, args...), l.Operator...)))
	return labkit.RunArgv(ctx, d.Exec, argv, strings.NewReader(input))
}

// Shares are the share sets of the hand-over files.
type Shares struct {
	UnsealKey []string
	Recovery  []string
}

// ReadShares collects the tagged shares ("<set>:<index>:<value>") of every
// hand-over file under the state directory. Share values are kept in memory
// only and never printed.
func ReadShares(stateDir string) (Shares, error) {
	files, err := filepath.Glob(filepath.Join(stateDir, "handover", "recovery-shares-*.txt"))
	if err != nil {
		return Shares{}, err
	}
	sort.Strings(files)
	var s Shares
	seen := map[string]bool{}
	for _, f := range files {
		data, err := os.ReadFile(f) //nolint:gosec // the deployer's hand-over file
		if err != nil {
			return Shares{}, err
		}
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if seen[line] {
				continue
			}
			switch {
			case strings.HasPrefix(line, "unseal-key:"):
				s.UnsealKey = append(s.UnsealKey, line)
			case strings.HasPrefix(line, "recovery:"):
				s.Recovery = append(s.Recovery, line)
			default:
				continue
			}
			seen[line] = true
		}
	}
	return s, nil
}
