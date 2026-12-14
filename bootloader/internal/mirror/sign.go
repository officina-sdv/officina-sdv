// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// CosignSigner signs with cosign through the secret store's transit key: the
// private key never leaves OpenBao. Signatures are stored as OCI 1.1
// referrers in the lab registry, and no request goes to a public
// transparency log.
type CosignSigner struct {
	// Binary is cosign; empty uses "cosign" from PATH.
	Binary string
	// OpenBaoAddr is the secret store's address.
	OpenBaoAddr string
	// Token returns the deployer's short-lived OpenBao token.
	Token func(ctx context.Context) (string, error)
	// PublicKeyFile holds the platform signing public key (PEM), for Signed.
	PublicKeyFile string
	// Robot authenticates pushes of signatures (the run's robot account).
	Robot *Robot
	// WorkDir receives the temporary registry configuration.
	WorkDir string
	// CACertFile is the lab CA (PEM), trusted for OpenBao and the registry.
	CACertFile string
}

// OfflineSigningConfig is a cosign signing configuration with no certificate
// authority, transparency log or timestamp authority: signatures are made
// with the key only and no public Sigstore service is contacted.
const OfflineSigningConfig = `{
  "mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json",
  "caUrls": [],
  "oidcUrls": [],
  "rekorTlogUrls": [],
  "tsaUrls": [],
  "rekorTlogConfig": {"selector": "ANY"},
  "tsaConfig": {"selector": "ANY"}
}
`

// kmsKey maps the platform key URI to cosign's KMS URI for OpenBao (which is
// API-compatible with the hashivault provider).
func kmsKey(uri string) (string, error) {
	name, ok := strings.CutPrefix(uri, "openbao://")
	if !ok || name == "" {
		return "", fmt.Errorf("signing key %q is not an openbao:// key", uri)
	}
	return "hashivault://" + name, nil
}

// dockerConfig writes a registry configuration with the robot account and
// returns its directory.
func (s CosignSigner) dockerConfig(ref string) (string, error) {
	dir, err := os.MkdirTemp(s.WorkDir, "cosign-")
	if err != nil {
		return "", err
	}
	auths := map[string]any{}
	if s.Robot != nil {
		host, _, _ := strings.Cut(ref, "/")
		auths[host] = map[string]string{"auth": base64.StdEncoding.EncodeToString([]byte(s.Robot.Name + ":" + s.Robot.Secret))}
	}
	cfg, err := json.Marshal(map[string]any{"auths": auths})
	if err != nil {
		return "", err
	}
	return dir, os.WriteFile(filepath.Join(dir, "config.json"), cfg, 0o600)
}

func (s CosignSigner) run(ctx context.Context, ref string, env []string, args ...string) error {
	bin := s.Binary
	if bin == "" {
		bin = "cosign"
	}
	dir, err := s.dockerConfig(ref)
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // fixed binary, arguments built here
	cmd.Env = append(os.Environ(), append(env, "DOCKER_CONFIG="+dir, "COSIGN_EXPERIMENTAL=0")...)
	if s.CACertFile != "" {
		cmd.Env = append(cmd.Env, "VAULT_CACERT="+s.CACertFile, "SSL_CERT_FILE="+s.CACertFile)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(out.String())
		if i := strings.LastIndexByte(msg, '\n'); i >= 0 {
			msg = msg[i+1:]
		}
		return fmt.Errorf("cosign %s: %w: %s", args[0], err, msg)
	}
	return nil
}

// Sign implements Signer.
func (s CosignSigner) Sign(ctx context.Context, ref string, o SignOptions) error {
	key, err := kmsKey(o.Key)
	if err != nil {
		return err
	}
	if s.Token == nil {
		return errors.New("no secret store token for signing")
	}
	tok, err := s.Token(ctx)
	if err != nil {
		return err
	}
	// cosign 3 signs without a transparency log or timestamp authority only
	// through a signing configuration that lists none of them.
	cfg := filepath.Join(s.WorkDir, "cosign-signing-config.json")
	if err := os.WriteFile(cfg, []byte(OfflineSigningConfig), 0o600); err != nil {
		return err
	}
	defer func() { _ = os.Remove(cfg) }()
	// No experimental referrers mode: cosign refuses it unless
	// COSIGN_EXPERIMENTAL=1, which the signer never sets.
	args := []string{"sign", "--yes", "--key", key, "--signing-config", cfg}
	if o.Recursive {
		args = append(args, "--recursive")
	}
	args = append(args, ref)
	return s.run(ctx, ref, []string{"VAULT_ADDR=" + s.OpenBaoAddr, "VAULT_TOKEN=" + tok}, args...)
}

// Signed implements Signer: an independent verification with the published
// public key, without a transparency log.
func (s CosignSigner) Signed(ctx context.Context, ref string) (bool, error) {
	err := s.run(ctx, ref, nil, "verify", "--key", s.PublicKeyFile, "--insecure-ignore-tlog=true", ref)
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return false, nil
	}
	return err == nil, err
}
