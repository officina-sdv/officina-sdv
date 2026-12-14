// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Where the one-time hand-over Secrets go.
const (
	handoverNamespace = "officina-handshake"
	handoverComponent = "break-glass-handover"
	// adminRotationAccount is the Argo Workflows SSO account that may
	// submit the secret rotation; it needs a service-account-token Secret.
	adminRotationAccount = "officina-admin-rotation"
	// rotationExecutorAccount runs the secret rotation's workflow executor;
	// the workflow controller mounts its service-account-token Secret into
	// the rotation's pod.
	rotationExecutorAccount = "officina-secret-rotation"
)

// tokenAccounts are the service accounts in handoverNamespace whose
// service-account-token Secrets the sso job creates.
var tokenAccounts = []string{adminRotationAccount, rotationExecutorAccount}

// secretCreator creates a Secret once.
type secretCreator interface {
	CreateSecret(ctx context.Context, ns, name, typ string, data, labels, annotations map[string]string) error
}

// handOverSecret runs issue with an in-memory writer and puts what it
// wrote, the issued password, into the one-time Secret name that the
// deployer reads and deletes. The password never reaches stdout, a log or
// a file, and no error names it.
func handOverSecret(ctx context.Context, c secretCreator, name string, stdout io.Writer, issue func(io.Writer) error) error {
	if name == "" {
		return errors.New("missing --handover-secret, the one-time Secret the deployer reads the password from")
	}
	var buf bytes.Buffer
	defer buf.Reset()
	if err := issue(&buf); err != nil {
		return err
	}
	pw := strings.TrimSpace(buf.String())
	if pw == "" {
		return errors.New("the issue returned no password")
	}
	if err := c.CreateSecret(ctx, handoverNamespace, name, "Opaque", map[string]string{"password": pw},
		map[string]string{"app.kubernetes.io/component": handoverComponent, "app.kubernetes.io/name": "officina-handshake"}, nil); err != nil {
		return fmt.Errorf("create the hand-over Secret %s/%s: %w", handoverNamespace, name, err)
	}
	_, _ = fmt.Fprintf(stdout, "break-glass password handed over in Secret %s/%s\n", handoverNamespace, name)
	return nil
}
