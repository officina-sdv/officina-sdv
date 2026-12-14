// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Shamir hand-over: the static unseal key is split into ShareCount shares of
// which any ShareThreshold rebuild it; OpenBao's recovery shares use the same
// numbers.
const (
	ShareCount     = 5
	ShareThreshold = 3
)

// ShareSet names a set of shares. The two sets are never interchangeable.
type ShareSet string

// The two share sets of the hand-over.
const (
	// UnsealKeySet are the shares of the static unseal key (recover-unseal-key).
	UnsealKeySet ShareSet = "unseal-key"
	// RecoverySet are OpenBao's recovery shares (generate-root).
	RecoverySet ShareSet = "recovery"
)

// Share is one share of a set, written as "<set>:<index>:<base64 value>".
type Share struct {
	Set   ShareSet
	Index int
	Value string
}

// NewShare returns a share of a set.
func NewShare(set ShareSet, index int, value string) Share {
	return Share{Set: set, Index: index, Value: value}
}

// String returns the share in its tagged form.
func (s Share) String() string { return fmt.Sprintf("%s:%d:%s", s.Set, s.Index, s.Value) }

// ParseShare parses the tagged form of a share. The error never shows the
// share's value.
func ParseShare(text string) (Share, error) {
	parts := strings.SplitN(strings.TrimSpace(text), ":", 3)
	if len(parts) != 3 {
		return Share{}, errors.New("not a share: want <set>:<index>:<value>")
	}
	set := ShareSet(parts[0])
	if set != UnsealKeySet && set != RecoverySet {
		return Share{}, fmt.Errorf("unknown share set %q", parts[0])
	}
	idx, err := strconv.Atoi(parts[1])
	if err != nil || idx < 0 || idx > 255 {
		return Share{}, fmt.Errorf("%s share: invalid index", set)
	}
	if parts[2] == "" {
		return Share{}, fmt.Errorf("%s share %d: empty value", set, idx)
	}
	if _, err := base64.StdEncoding.DecodeString(parts[2]); err != nil {
		return Share{}, fmt.Errorf("%s share %d: value is not base64", set, idx)
	}
	return Share{Set: set, Index: idx, Value: parts[2]}, nil
}

// parseSet parses shares and refuses any share of another set, naming its set.
func parseSet(want ShareSet, lines []string) ([]Share, error) {
	out := make([]Share, 0, len(lines))
	for i, l := range lines {
		s, err := ParseShare(l)
		if err != nil {
			return nil, fmt.Errorf("share %d: %w", i+1, err)
		}
		if s.Set != want {
			return nil, fmt.Errorf("share %d is one of the %s shares, but %s shares are asked for", i+1, s.Set, want)
		}
		out = append(out, s)
	}
	return out, nil
}

// GF(2^8) arithmetic with the AES polynomial x^8 + x^4 + x^3 + x + 1.
func gfMul(a, b byte) byte {
	var p byte
	for b > 0 {
		if b&1 == 1 {
			p ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= 0x1b
		}
		b >>= 1
	}
	return p
}

func gfInv(a byte) byte {
	// a^254 is the inverse of a in GF(2^8).
	r := byte(1)
	for range 254 {
		r = gfMul(r, a)
	}
	return r
}

// SplitUnsealKey splits the static unseal key into ShareCount unseal-key
// shares with threshold ShareThreshold (indexes 1 to ShareCount).
func SplitUnsealKey(key []byte) ([]Share, error) {
	if len(key) == 0 {
		return nil, errors.New("empty unseal key")
	}
	ys := make([][]byte, ShareCount)
	for i := range ys {
		ys[i] = make([]byte, len(key))
	}
	coef := make([]byte, ShareThreshold-1)
	for b, secret := range key {
		if _, err := rand.Read(coef); err != nil {
			return nil, err
		}
		for i := range ShareCount {
			x := byte(i + 1)
			// Horner: secret + c1*x + c2*x^2.
			y := byte(0)
			for j := len(coef) - 1; j >= 0; j-- {
				y = gfMul(y, x) ^ coef[j]
			}
			ys[i][b] = gfMul(y, x) ^ secret
		}
	}
	out := make([]Share, ShareCount)
	for i := range out {
		out[i] = NewShare(UnsealKeySet, i+1, base64.StdEncoding.EncodeToString(ys[i]))
	}
	return out, nil
}

// CombineShares rebuilds a secret from at least ShareThreshold shares of set.
// A share of the other set is refused with a message naming its set; no
// message shows share material.
func CombineShares(set ShareSet, lines []string) ([]byte, error) {
	shares, err := parseSet(set, lines)
	if err != nil {
		return nil, err
	}
	seen := map[int]bool{}
	var xs []byte
	var ys [][]byte
	for _, s := range shares {
		if s.Index < 1 || s.Index > 255 {
			return nil, fmt.Errorf("%s share with invalid index %d", set, s.Index)
		}
		if seen[s.Index] {
			continue
		}
		seen[s.Index] = true
		v, _ := base64.StdEncoding.DecodeString(s.Value)
		if len(ys) > 0 && len(v) != len(ys[0]) {
			return nil, fmt.Errorf("%s shares of different lengths", set)
		}
		xs = append(xs, byte(s.Index))
		ys = append(ys, v)
	}
	if len(xs) < ShareThreshold {
		return nil, fmt.Errorf("%d different %s shares given, %d are needed", len(xs), set, ShareThreshold)
	}
	out := make([]byte, len(ys[0]))
	for b := range out {
		// Lagrange interpolation at x = 0.
		var acc byte
		for i := range xs {
			num, den := byte(1), byte(1)
			for j := range xs {
				if i == j {
					continue
				}
				num = gfMul(num, xs[j])
				den = gfMul(den, xs[i]^xs[j])
			}
			acc ^= gfMul(ys[i][b], gfMul(num, gfInv(den)))
		}
		out[b] = acc
	}
	return out, nil
}
