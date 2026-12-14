// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
)

// resume completes an interrupted first install whose hand-over was written:
// it obtains a new root token with generate-root and three recovery shares,
// read from the hand-over file when it is still there unchanged, otherwise
// typed at the terminal. The hand-over is not shown again.
func (s *Setup) resume(ctx context.Context, st handoverState) error {
	shares, err := s.recoveryShares(ctx, st)
	if err != nil {
		return err
	}
	token, err := generateRoot(ctx, s.Client, shares)
	if err != nil {
		return err
	}
	s.Client.SetToken(token)
	s.logf("openbao: new root token generated with three recovery shares")
	return nil
}

// recoveryShares returns three recovery shares from the hand-over file of the
// recorded run if its SHA-256 still matches, otherwise from the terminal.
func (s *Setup) recoveryShares(ctx context.Context, st handoverState) ([]Share, error) {
	if st.RunID != "" && st.SHA256 != "" {
		data, err := os.ReadFile(HandoverPath(s.StateDir, st.RunID))
		if err == nil {
			sum := sha256.Sum256(data)
			if hex.EncodeToString(sum[:]) == st.SHA256 {
				var out []Share
				sc := bufio.NewScanner(bytes.NewReader(data))
				for sc.Scan() {
					if sh, err := ParseShare(sc.Text()); err == nil && sh.Set == RecoverySet {
						out = append(out, sh)
					}
				}
				if len(out) >= ShareThreshold {
					s.logf("openbao: recovery shares read from the hand-over file")
					return out[:ShareThreshold], nil
				}
			}
		}
	}
	if s.Shares == nil {
		return nil, errors.New("openbao: the hand-over file is gone or changed, and no terminal is available for the recovery shares")
	}
	s.logf("openbao: the hand-over file is gone or changed; asking for %d recovery shares", ShareThreshold)
	lines, err := s.Shares.ReadShares(ctx, RecoverySet, ShareThreshold)
	if err != nil {
		return nil, err
	}
	return parseSet(RecoverySet, lines)
}

// generateRoot runs generate-root with recovery shares and returns the new
// root token, decoded with the attempt's one-time password.
func generateRoot(ctx context.Context, c *Client, shares []Share) (string, error) {
	_ = c.do(ctx, http.MethodDelete, "sys/generate-root/attempt", nil, nil)
	var start struct {
		Nonce string `json:"nonce"`
		OTP   string `json:"otp"`
	}
	if err := c.do(ctx, http.MethodPost, "sys/generate-root/attempt", map[string]any{}, &start); err != nil {
		return "", err
	}
	if start.Nonce == "" || start.OTP == "" {
		return "", errors.New("openbao: generate-root returned no nonce or one-time password")
	}
	var encoded string
	for i, sh := range shares {
		var r struct {
			Complete     bool   `json:"complete"`
			EncodedToken string `json:"encoded_token"`
		}
		if err := c.do(ctx, http.MethodPost, "sys/generate-root/update", map[string]any{"key": sh.Value, "nonce": start.Nonce}, &r); err != nil {
			return "", fmt.Errorf("openbao: recovery share %d refused: %w", i+1, err)
		}
		if r.Complete {
			encoded = r.EncodedToken
			break
		}
	}
	if encoded == "" {
		return "", errors.New("openbao: generate-root did not complete")
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(encoded, "="))
	if err != nil {
		return "", errors.New("openbao: generate-root returned an undecodable token")
	}
	if len(raw) != len(start.OTP) {
		return "", errors.New("openbao: generate-root token and one-time password differ in length")
	}
	tok := make([]byte, len(raw))
	for i := range raw {
		tok[i] = raw[i] ^ start.OTP[i]
	}
	return string(tok), nil
}
