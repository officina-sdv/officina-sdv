// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package audit_test

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/audit"
)

// The alert format is shared with the handshake, which raises break-glass
// login alerts from inside the cluster: both read and write the same
// fixture byte for byte.
func TestAlertFormatFixture(t *testing.T) {
	want, err := os.ReadFile("../../../conformance/testdata/alerts/break-glass-login.json")
	if err != nil {
		t.Fatal(err)
	}
	var a audit.Alert
	if err := json.Unmarshal(want, &a); err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(append(got, '\n'), want) {
		t.Errorf("round trip\n got %s\nwant %s", got, want)
	}
	if a.State() != audit.StateRaised {
		t.Errorf("state %s", a.State())
	}
}
