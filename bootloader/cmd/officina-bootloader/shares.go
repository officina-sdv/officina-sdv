// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
)

// terminalShares reads shares typed at the terminal, without echo, one per
// prompt that names the set it asks for. They are never taken from
// arguments or files.
type terminalShares struct {
	in  *os.File
	out io.Writer
}

func (t terminalShares) ReadShares(_ context.Context, set openbao.ShareSet, n int) ([]string, error) {
	if t.in == nil || !term.IsTerminal(int(t.in.Fd())) { //nolint:gosec // a file descriptor fits in int
		return nil, errors.New("the " + string(set) + " shares must be typed at a terminal")
	}
	out := make([]string, 0, n)
	for i := 1; i <= n; i++ {
		fmt.Fprintf(t.out, "%s share %d of %d: ", set, i, n)
		b, err := term.ReadPassword(int(t.in.Fd())) //nolint:gosec // a file descriptor fits in int
		fmt.Fprintln(t.out)
		if err != nil {
			return nil, err
		}
		out = append(out, strings.TrimSpace(string(b)))
	}
	return out, nil
}
