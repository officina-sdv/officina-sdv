// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Command officina-handshake wires the platform tools together. Each
// subcommand is idempotent: a second run changes nothing and prints
// "changes: 0".
//
//	officina-handshake storage [flags]
//	officina-handshake sso|harbor|rgw [flags]
//	officina-handshake rotate-secrets --scope due|overdue|all [flags]
//	officina-handshake rotate-harbor-admin|rotate-keycloak-break-glass|rotate-robots [flags]
//	officina-handshake break-glass-issue --account harbor|keycloak [flags]
package main

import (
	"context"
	"crypto/sha1" //nolint:gosec // the S3 store identifies an OIDC issuer by the SHA-1 thumbprint of its CA
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/kv"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/rgw"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/storage"
)

// Defaults inside the cluster.
const (
	serviceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"
	defaultIssuer     = "https://kubernetes.default.svc.cluster.local"
	defaultRole       = "officina-handshake"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: officina-handshake storage|sso|harbor|rgw|rotate-secrets|rotate-harbor-admin|rotate-keycloak-break-glass|rotate-robots|break-glass-issue [flags]")
		return 2
	}
	if args[0] == "ceph-observe" || args[0] == "ceph-guard" || args[0] == "install-self" {
		return runReadiness(ctx, args[0], args[1:], stdout, stderr)
	}
	if args[0] == "storage" {
		return runStorage(ctx, args[1:], stdout, stderr)
	}
	if _, ok := jobs[args[0]]; ok {
		return runJob(ctx, args[0], args[1:], stdout, stderr)
	}
	fmt.Fprintf(stderr, "officina-handshake: unknown command %q\n", args[0])
	return 2
}

// storageFlags are the inputs of the storage job.
type storageFlags struct {
	readinessConfig string
	rgwEndpoint     string
	rgwCredentials  string
	openbaoAddr     string
	openbaoCA       string
	openbaoRole     string
	tokenFile       string
	issuer          string
	issuerCA        string
	apiServer       string
	retentionDays   int
	maxAgeDays      int
	conformance     bool
	keycloakZone    string
}

func parseStorage(args []string, stderr io.Writer) (storageFlags, error) {
	var f storageFlags
	fs := flag.NewFlagSet("storage", flag.ContinueOnError)
	fs.StringVar(&f.readinessConfig, "readiness-config", "", "explicit isolated PoC readiness configuration")
	fs.SetOutput(stderr)
	fs.StringVar(&f.rgwEndpoint, "rgw-endpoint", "", "URL of the S3 store's RGW service")
	fs.StringVar(&f.rgwCredentials, "rgw-credentials", "", "directory holding AccessKey and SecretKey of the administration user, or secret:<namespace>/<name>")
	fs.StringVar(&f.apiServer, "api-server", "https://kubernetes.default.svc", "Kubernetes API, for --rgw-credentials secret:<namespace>/<name>")
	fs.StringVar(&f.openbaoAddr, "openbao-addr", "", "URL of the secret store")
	fs.StringVar(&f.openbaoCA, "openbao-ca", "", "CA certificate of the secret store (PEM); the system roots when empty")
	fs.StringVar(&f.openbaoRole, "openbao-role", defaultRole, "Kubernetes auth role in the secret store")
	fs.StringVar(&f.tokenFile, "token-file", filepath.Join(serviceAccountDir, "token"), "service-account token for the secret store login")
	fs.StringVar(&f.issuer, "issuer", defaultIssuer, "Kubernetes service-account issuer")
	fs.StringVar(&f.issuerCA, "issuer-ca", filepath.Join(serviceAccountDir, "ca.crt"), "CA certificate of the issuer's TLS endpoint (PEM)")
	fs.IntVar(&f.retentionDays, "retention-days", 0, "default COMPLIANCE retention of the evidence and audit buckets")
	fs.IntVar(&f.maxAgeDays, "max-age-days", 30, "maximum age of rotatable managed secrets")
	fs.BoolVar(&f.conformance, "conformance-enabled", false, "create the conformance-writer role (test labs)")
	fs.StringVar(&f.keycloakZone, "keycloak-zone", "", "lab DNS zone: the deployer's evidence roles also trust officina-admin tokens of keycloak.<zone>")
	if err := fs.Parse(args); err != nil {
		return f, err
	}
	var missing []string
	for name, v := range map[string]string{"--rgw-endpoint": f.rgwEndpoint, "--rgw-credentials": f.rgwCredentials, "--openbao-addr": f.openbaoAddr} {
		if v == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return f, fmt.Errorf("missing %s", strings.Join(missing, ", "))
	}
	if f.retentionDays < 1 {
		return f, errors.New("--retention-days must be at least 1")
	}
	return f, nil
}

func readTrimmed(path string) (string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // mounted Secret and token paths given by the chart
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// thumbprints returns the SHA-1 thumbprint of every certificate in a PEM file.
func thumbprints(path string) ([]string, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the service account's CA bundle
	if err != nil {
		return nil, err
	}
	var out []string
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		sum := sha1.Sum(b.Bytes) //nolint:gosec // identifier required by the S3 store, not a security control
		out = append(out, hex.EncodeToString(sum[:]))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s holds no certificate", path)
	}
	return out, nil
}

func httpClient(caFile string) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		pem, err := os.ReadFile(caFile) //nolint:gosec // CA file given by the chart
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no certificate", caFile)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: tr, Timeout: time.Minute}, nil
}

func runStorage(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	f, err := parseStorage(args, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "officina-handshake storage: %v\n", err)
		return 2
	}
	res, err := storageJob(ctx, f)
	if werr := res.Summary.Write(stdout); werr != nil && err == nil {
		err = werr
	}
	if err != nil {
		fmt.Fprintf(stderr, "officina-handshake storage: %v\n", err)
		return 1
	}
	return 0
}

// rgwCredentials returns the administration user's key: from a directory
// holding AccessKey and SecretKey, or, for "secret:<namespace>/<name>", from
// that Secret through the Kubernetes API with the job's service account.
func rgwCredentials(ctx context.Context, f storageFlags, jwt string) (access, secret string, err error) {
	if ref, ok := strings.CutPrefix(f.rgwCredentials, "secret:"); ok {
		ns, name, ok := strings.Cut(ref, "/")
		if !ok || ns == "" || name == "" {
			return "", "", fmt.Errorf("--rgw-credentials %q is not secret:<namespace>/<name>", f.rgwCredentials)
		}
		hc, err := httpClient(f.issuerCA)
		if err != nil {
			return "", "", err
		}
		data, err := kubeSecret(ctx, hc, f.apiServer, jwt, ns, name)
		if err != nil {
			return "", "", err
		}
		if data["AccessKey"] == "" || data["SecretKey"] == "" {
			return "", "", fmt.Errorf("the Secret %s/%s holds no AccessKey and SecretKey", ns, name)
		}
		return data["AccessKey"], data["SecretKey"], nil
	}
	access, err = readTrimmed(filepath.Join(f.rgwCredentials, "AccessKey"))
	if err != nil {
		return "", "", errors.New("the administration user's access key cannot be read")
	}
	secret, err = readTrimmed(filepath.Join(f.rgwCredentials, "SecretKey"))
	if err != nil {
		return "", "", errors.New("the administration user's secret key cannot be read")
	}
	return access, secret, nil
}

// kubeSecret reads a Secret through the Kubernetes API. Errors name the
// Secret and the status, never a value.
func kubeSecret(ctx context.Context, hc *http.Client, apiServer, jwt, ns, name string) (map[string]string, error) {
	u := strings.TrimSuffix(apiServer, "/") + "/api/v1/namespaces/" + ns + "/secrets/" + name
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("read Secret %s/%s: %w", ns, name, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("read Secret %s/%s: %s", ns, name, resp.Status)
	}
	var s struct {
		Data map[string][]byte `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&s); err != nil {
		return nil, fmt.Errorf("read Secret %s/%s: %w", ns, name, err)
	}
	out := make(map[string]string, len(s.Data))
	for k, v := range s.Data {
		out[k] = strings.TrimSpace(string(v))
	}
	return out, nil
}

func storageJob(ctx context.Context, f storageFlags) (storage.Result, error) {
	jwt, err := readTrimmed(f.tokenFile)
	if err != nil {
		return storage.Result{}, fmt.Errorf("service-account token: %w", err)
	}
	access, secret, err := rgwCredentials(ctx, f, jwt)
	if err != nil {
		return storage.Result{}, err
	}
	thumbs, err := thumbprints(f.issuerCA)
	if err != nil {
		return storage.Result{}, err
	}
	hc, err := httpClient(f.openbaoCA)
	if err != nil {
		return storage.Result{}, err
	}
	rgwHTTP := &http.Client{Timeout: time.Minute}
	if f.readinessConfig != "" {
		guard, err := storageReadinessGuard(f)
		if err != nil {
			return storage.Result{}, err
		}
		guardStorageClient(hc, guard)
		guardStorageClient(rgwHTTP, guard)
	}
	store := &kv.Client{Addr: f.openbaoAddr, HTTP: hc}
	if err := store.Login(ctx, f.openbaoRole, jwt); err != nil {
		return storage.Result{}, err
	}
	client := &rgw.Client{Endpoint: f.rgwEndpoint, AccessKey: access, SecretKey: secret, HTTP: rgwHTTP}
	return storage.Run(ctx, storage.Config{
		IssuerURL: f.issuer, IssuerThumbprints: thumbs, RetentionDays: f.retentionDays,
		MaxAgeDays: f.maxAgeDays, ConformanceEnabled: f.conformance, KeycloakZone: f.keycloakZone,
	}, client, store)
}
