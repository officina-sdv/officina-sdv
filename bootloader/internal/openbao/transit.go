// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"sort"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// configureTransit mounts transit and creates the non-exportable ECDSA P-256
// signing key; it returns the key's public key (PEM).
func (s *Setup) configureTransit(ctx context.Context) (string, error) {
	if err := s.enable(ctx, "sys/mounts", "transit/", map[string]any{"type": "transit"}); err != nil {
		return "", err
	}
	if _, err := ReadPublicKey(ctx, s.Client); IsNotFound(err) {
		body := map[string]any{"type": "ecdsa-p256", "exportable": false, "allow_plaintext_backup": false}
		if err := s.Client.do(ctx, http.MethodPost, "transit/keys/"+SigningKey, body, nil); err != nil {
			return "", err
		}
		s.logf("openbao: signing key %s created", SigningKey)
	} else if err != nil {
		return "", err
	}
	return ReadPublicKey(ctx, s.Client)
}

// ReadPublicKey returns the public key (PEM) of the latest version of the
// signing key.
func ReadPublicKey(ctx context.Context, c *Client) (string, error) {
	var r struct {
		Data struct {
			Type       string `json:"type"`
			Exportable bool   `json:"exportable"`
			Keys       map[string]struct {
				PublicKey string `json:"public_key"`
			} `json:"keys"`
		} `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, "transit/keys/"+SigningKey, nil, &r); err != nil {
		return "", err
	}
	if r.Data.Type != "ecdsa-p256" || r.Data.Exportable {
		return "", fmt.Errorf("signing key %s is %q (exportable %v), want a non-exportable ecdsa-p256 key", SigningKey, r.Data.Type, r.Data.Exportable)
	}
	versions := make([]string, 0, len(r.Data.Keys))
	for v := range r.Data.Keys {
		versions = append(versions, v)
	}
	if len(versions) == 0 {
		return "", errors.New("signing key has no version")
	}
	sort.Slice(versions, func(i, j int) bool {
		if len(versions[i]) != len(versions[j]) {
			return len(versions[i]) < len(versions[j])
		}
		return versions[i] < versions[j]
	})
	return r.Data.Keys[versions[len(versions)-1]].PublicKey, nil
}

// KeyFingerprint returns "sha256:<hex>" of the DER public key of a PEM
// public key (the evidence record's signingKeyFingerprint).
func KeyFingerprint(publicKeyPEM string) (string, error) {
	b, _ := pem.Decode([]byte(publicKeyPEM))
	if b == nil || b.Type != "PUBLIC KEY" {
		return "", errors.New("not a PEM public key")
	}
	sum := sha256.Sum256(b.Bytes)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// publishPublicKey writes the public key to ConfigMap
// officina-system/platform-signing-key.
func publishPublicKey(ctx context.Context, kube kubernetes.Interface, pub string) error {
	cms := kube.CoreV1().ConfigMaps(SystemNamespace)
	cm, err := cms.Get(ctx, SigningKeyConfigMap, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		_, err = cms.Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: SigningKeyConfigMap, Namespace: SystemNamespace},
			Data:       map[string]string{SigningKeyField: pub},
		}, metav1.CreateOptions{})
		return err
	}
	if err != nil {
		return err
	}
	if cm.Data[SigningKeyField] == pub {
		return nil
	}
	if cm.Data == nil {
		cm.Data = map[string]string{}
	}
	cm.Data[SigningKeyField] = pub
	_, err = cms.Update(ctx, cm, metav1.UpdateOptions{})
	return err
}

// publishedPublicKey reads the published signing public key ("" if none).
func publishedPublicKey(ctx context.Context, kube kubernetes.Interface) (string, error) {
	cm, err := kube.CoreV1().ConfigMaps(SystemNamespace).Get(ctx, SigningKeyConfigMap, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return cm.Data[SigningKeyField], nil
}
