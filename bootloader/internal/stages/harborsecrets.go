// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"time"

	"golang.org/x/crypto/bcrypt"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Namespaces of the generated stage-3 Secrets.
const (
	HarborNamespace = "harbor"
	ArgoCDNamespace = "argocd"
)

// registryUser is the user of Harbor's internal registry credentials.
const registryUser = "harbor_registry_user"

// alphanumeric is the alphabet of generated passwords and keys.
const alphanumeric = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// generatedSecret is one Secret the deployer generates, and how to fill it.
type generatedSecret struct {
	namespace, name string
	generate        func() (map[string][]byte, error)
}

// randomString returns n characters of the alphanumeric alphabet from the
// system's random source.
func randomString(n int) (string, error) {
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

func randomValue(key string, n int) func() (map[string][]byte, error) {
	return func() (map[string][]byte, error) {
		v, err := randomString(n)
		if err != nil {
			return nil, err
		}
		return map[string][]byte{key: []byte(v)}, nil
	}
}

// tokenSigningPair is the key and self-signed certificate that Harbor's token
// service signs registry tokens with (an RSA key, as Harbor requires).
func tokenSigningPair() (map[string][]byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "harbor-token-service"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return map[string][]byte{
		"tls.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		"tls.key": pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
	}, nil
}

// registryCredentials is the password of Harbor's internal registry user and
// its htpasswd (bcrypt) entry.
func registryCredentials() (map[string][]byte, error) {
	pw, err := randomString(32)
	if err != nil {
		return nil, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	return map[string][]byte{
		"REGISTRY_PASSWD":   []byte(pw),
		"REGISTRY_HTPASSWD": []byte(registryUser + ":" + string(hash)),
	}, nil
}

// harborSecrets are Harbor's internal secrets, each referenced by the Harbor
// chart as an existing Secret. Harbor needs 16 characters for its core,
// jobservice and data encryption secrets and 32 for the XSRF key.
var harborSecrets = []generatedSecret{
	{HarborNamespace, "harbor-core-internal", randomValue("secret", 16)},
	{HarborNamespace, "harbor-core-token", tokenSigningPair},
	{HarborNamespace, "harbor-xsrf", randomValue("CSRF_KEY", 32)},
	{HarborNamespace, "harbor-jobservice-internal", randomValue("JOBSERVICE_SECRET", 16)},
	{HarborNamespace, "harbor-registry-http", randomValue("REGISTRY_HTTP_SECRET", 32)},
	{HarborNamespace, "harbor-registry-credentials", registryCredentials},
	{HarborNamespace, "harbor-database", randomValue("password", 32)},
	{HarborNamespace, "harbor-valkey", randomValue("REDIS_PASSWORD", 32)},
	{HarborNamespace, "harbor-secret-key", randomValue("secretKey", 16)},
	// The local admin's first password (64 characters): Harbor reads it at
	// its first start; the deployer configures Harbor with it until
	// handshake rotates it at the end of the install.
	{HarborNamespace, HarborAdminSecret, randomValue(HarborAdminPasswordKey, 64)},
}

// Harbor's admin password Secret, referenced by the chart's
// existingSecretAdminPassword.
const (
	HarborAdminSecret      = "harbor-admin"
	HarborAdminPasswordKey = "HARBOR_ADMIN_PASSWORD" //nolint:gosec // a key name, not a credential
)

// argoCDServerKey is the key Argo CD signs its session tokens with; the chart
// does not generate it.
var argoCDServerKey = generatedSecret{ArgoCDNamespace, "argocd-secret", randomValue("server.secretkey", 48)}

// EnsureHarborSecrets creates every missing internal Secret of Harbor in
// namespace harbor through the Kubernetes API, before Harbor is installed,
// and returns how many it created. An existing Secret is never changed. No
// generated value is logged or returned in an error.
func EnsureHarborSecrets(ctx context.Context, kube kubernetes.Interface, log *slog.Logger) (int, error) {
	return ensureGenerated(ctx, kube, log, harborSecrets)
}

// EnsureArgoCDServerKey creates Argo CD's server key Secret in namespace
// argocd when it is missing, and returns how many Secrets it created.
func EnsureArgoCDServerKey(ctx context.Context, kube kubernetes.Interface, log *slog.Logger) (int, error) {
	return ensureGenerated(ctx, kube, log, []generatedSecret{argoCDServerKey})
}

func ensureGenerated(ctx context.Context, kube kubernetes.Interface, log *slog.Logger, list []generatedSecret) (int, error) {
	created := 0
	for _, g := range list {
		secrets := kube.CoreV1().Secrets(g.namespace)
		_, err := secrets.Get(ctx, g.name, metav1.GetOptions{})
		if err == nil {
			continue
		}
		if !apierrors.IsNotFound(err) {
			return created, fmt.Errorf("read Secret %s/%s: %w", g.namespace, g.name, err)
		}
		data, err := g.generate()
		if err != nil {
			return created, fmt.Errorf("generate Secret %s/%s: %w", g.namespace, g.name, err)
		}
		s := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      g.name,
				Namespace: g.namespace,
				Labels:    map[string]string{"officina-sdv.github.io/installed-by": FieldManager},
			},
			Type: corev1.SecretTypeOpaque,
			Data: data,
		}
		if _, err := secrets.Create(ctx, s, metav1.CreateOptions{FieldManager: FieldManager}); err != nil {
			// The API error names the object, never its data.
			return created, fmt.Errorf("create Secret %s/%s: %w", g.namespace, g.name, err)
		}
		created++
		log.Info("generated Secret created", "namespace", g.namespace, "name", g.name)
	}
	return created, nil
}

// GeneratedValues returns the generated values of the deployer-owned managed
// secrets, read back from the Secrets in harbor and argocd, in the shape the
// OpenBao writer stores them (entry name → key → value).
func GeneratedValues(ctx context.Context, kube kubernetes.Interface) (map[string]map[string]string, error) {
	get := func(ns, name, key string) (string, error) {
		s, err := kube.CoreV1().Secrets(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return "", fmt.Errorf("read Secret %s/%s: %w", ns, name, err)
		}
		v, ok := s.Data[key]
		if !ok || len(v) == 0 {
			return "", fmt.Errorf("the Secret %s/%s has no key %s", ns, name, key)
		}
		return string(v), nil
	}
	fields := map[string][3]string{
		"coreSecret":                  {HarborNamespace, "harbor-core-internal", "secret"},
		"jobserviceSecret":            {HarborNamespace, "harbor-jobservice-internal", "JOBSERVICE_SECRET"},
		"registrySecret":              {HarborNamespace, "harbor-registry-http", "REGISTRY_HTTP_SECRET"},
		"registryCredentialsPassword": {HarborNamespace, "harbor-registry-credentials", "REGISTRY_PASSWD"},
		"xsrfKey":                     {HarborNamespace, "harbor-xsrf", "CSRF_KEY"},
		"tokenSigningKey":             {HarborNamespace, "harbor-core-token", "tls.key"},
		"databasePassword":            {HarborNamespace, "harbor-database", "password"},
		"valkeyPassword":              {HarborNamespace, "harbor-valkey", "REDIS_PASSWORD"},
	}
	internal := map[string]string{}
	for k, f := range fields {
		v, err := get(f[0], f[1], f[2])
		if err != nil {
			return nil, err
		}
		internal[k] = v
	}
	secretKey, err := get(HarborNamespace, "harbor-secret-key", "secretKey")
	if err != nil {
		return nil, err
	}
	serverKey, err := get(ArgoCDNamespace, "argocd-secret", "server.secretkey")
	if err != nil {
		return nil, err
	}
	admin, err := get(HarborNamespace, HarborAdminSecret, HarborAdminPasswordKey)
	if err != nil {
		return nil, err
	}
	return map[string]map[string]string{
		"harbor-internal":   internal,
		"harbor-secret-key": {"secretKey": secretKey},
		"argocd-server-key": {"server.secretkey": serverKey},
		"harbor-admin":      {"password": admin},
	}, nil
}
