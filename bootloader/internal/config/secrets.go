// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"strings"
)

const reasonSecretMaterial = "secret material must be given as a file path"

// secretRefFields are the fields that must be a SecretFileRef object.
var secretRefFields = map[string]bool{
	"certificateAuthority.privateKey": true,
	"access.sshPrivateKey":            true,
}

// secretKeyWords mark a key whose inline scalar value is secret material.
var secretKeyWords = []string{"password", "passwd", "token", "secret", "privatekey", "apikey"}

// findSecretMaterial reports every field whose value looks like secret
// material: a PEM block, a scalar under a password, token or secret key, or a
// SecretFileRef given inline. It runs before every other rule, so that the
// refusal names the secret and never an unrelated rule.
func findSecretMaterial(root map[string]any) []FieldError {
	var out []FieldError
	var walk func(path, key string, v any)
	walk = func(path, key string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for _, k := range sortedKeys(x) {
				walk(join(path, k), k, x[k])
			}
		case []any:
			for i, e := range x {
				walk(index(path, i), "", e)
			}
		case string:
			if strings.Contains(x, "-----BEGIN") || secretRefFields[path] || isSecretKey(key) {
				out = append(out, FieldError{Field: path, Reason: reasonSecretMaterial})
			}
		case json.Number, bool:
			if secretRefFields[path] || isSecretKey(key) {
				out = append(out, FieldError{Field: path, Reason: reasonSecretMaterial})
			}
		}
	}
	for _, k := range sortedKeys(root) {
		walk(k, k, root[k])
	}
	return out
}

func isSecretKey(key string) bool {
	k := strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(key))
	for _, w := range secretKeyWords {
		if strings.Contains(k, w) {
			return true
		}
	}
	return false
}
