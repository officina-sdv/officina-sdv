// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"context"
	"errors"
	"strings"

	"k8s.io/client-go/kubernetes"

	"github.com/officina-sdv/officina-sdv/bootloader/kubecsr"
)

// ExistingClusterRequest asks an existing cluster for the run's client
// certificate through the Kubernetes CSR API.
type ExistingClusterRequest struct {
	// Admin reaches the cluster with its administrator kubeconfig; it is
	// used for the CSR only.
	Admin kubernetes.Interface
	RunID string
	// RunDir receives the key, the certificate and the kubeconfig.
	RunDir string
	// APIServer and ClusterCA are written into the run's kubeconfig.
	APIServer string
	ClusterCA []byte
}

// ExistingClusterCertificate obtains the run's one-hour certificate for
// CN=officina-bootloader:<runId>, O=officina:deployer (the subject the first
// server signs on a lab with servers) and writes it like ClientCertificate.
func ExistingClusterCertificate(ctx context.Context, r ExistingClusterRequest) (*Credential, error) {
	if r.Admin == nil || r.RunID == "" || r.RunDir == "" || r.APIServer == "" || len(r.ClusterCA) == 0 {
		return nil, errors.New("client certificate: incomplete request")
	}
	c, err := kubecsr.Issue(ctx, kubecsr.Request{
		Client:       r.Admin,
		Name:         "officina-bootloader-" + strings.ToLower(r.RunID),
		CommonName:   "officina-bootloader:" + r.RunID,
		Organization: []string{DeployerGroup},
		Lifetime:     CredentialLifetime,
	})
	if err != nil {
		return nil, err
	}
	return saveCredential(CertRequest{RunID: r.RunID, RunDir: r.RunDir, APIServer: r.APIServer}, c.KeyPEM, c.CertPEM, r.ClusterCA, c.NotAfter)
}
