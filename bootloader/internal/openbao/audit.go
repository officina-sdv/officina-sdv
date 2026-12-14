// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao

import (
	"context"
	"fmt"
	"net/http"
)

// checkAudit checks the two audit devices that the server configuration
// declares: the file device on the persistent audit volume and the http
// device to the audit collector. OpenBao refuses audit devices created
// through its API, so the setup only reads them.
func (s *Setup) checkAudit(ctx context.Context) error {
	var r struct {
		Data map[string]struct {
			Type    string            `json:"type"`
			Options map[string]string `json:"options"`
		} `json:"data"`
	}
	if err := s.Client.do(ctx, http.MethodGet, "sys/audit", nil, &r); err != nil {
		return err
	}
	for _, want := range []struct{ path, typ, option, value string }{
		{"file/", "file", "file_path", AuditFilePath},
		{"http/", "http", "uri", AuditCollectorURL},
	} {
		d, ok := r.Data[want.path]
		if !ok || d.Type != want.typ || d.Options[want.option] != want.value {
			return fmt.Errorf("openbao: audit device %s is not the %s device with %s %s that the server configuration declares",
				want.path, want.typ, want.option, want.value)
		}
	}
	return nil
}
