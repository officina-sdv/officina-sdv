// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao

import (
	"context"
	"crypto/rand"
	"math/big"
	"time"
)

// KV entries the setup writes once.
const (
	caKeyPath  = "officina/pki/ca"
	stsKeyPath = "officina/rgw/sts-key"
	// stsKeyLength is the length of RGW's STS key (16 characters).
	stsKeyLength = 16
)

const alphanumeric = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// RandomString returns n characters of an alphanumeric alphabet from the
// system's random source.
func RandomString(n int) (string, error) {
	out := make([]byte, n)
	max := big.NewInt(int64(len(alphanumeric)))
	for i := range out {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = alphanumeric[v.Int64()]
	}
	return string(out), nil
}

// configureKV mounts the KV version 2 engine at kv/.
func (s *Setup) configureKV(ctx context.Context) error {
	return s.enable(ctx, "sys/mounts", "kv/", map[string]any{"type": "kv", "options": map[string]any{"version": "2"}})
}

// storeGenerated stores the CA key and a generated STS key, each once.
func (s *Setup) storeGenerated(ctx context.Context) error {
	if len(s.CAKeyPEM) > 0 {
		if err := s.createOnce(ctx, caKeyPath, map[string]any{"tls.key": string(s.CAKeyPEM)}); err != nil {
			return err
		}
	}
	key, err := RandomString(stsKeyLength)
	if err != nil {
		return err
	}
	return s.createOnce(ctx, stsKeyPath, map[string]any{"key": key})
}

// createOnce writes an entry unless it exists, with its rotatedAt metadata.
func (s *Setup) createOnce(ctx context.Context, path string, data map[string]any) error {
	if _, err := s.Client.ReadKV(ctx, path); err == nil {
		return nil
	} else if !IsNotFound(err) {
		return err
	}
	if err := s.Client.CreateKV(ctx, path, data); err != nil {
		return err
	}
	if err := s.Client.SetKVCustomMetadata(ctx, path, map[string]string{"rotatedAt": time.Now().UTC().Format(time.RFC3339)}); err != nil {
		return err
	}
	s.logf("openbao: kv/%s stored", path)
	return nil
}
