// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck_test

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The deployer checks every locked artefact against its upstream source and
// mirrors it into the lab registry, over HTTPS to the public registries.
// Its image had no CA certificates, so the first such request failed with
// "certificate signed by unknown authority". The runtime installs the
// distribution's ca-certificates from the pinned snapshot, and the package
// list records it.
func TestDeployerImageInstallsCACertificates(t *testing.T) {
	cf, err := os.ReadFile("../../bootloader/Containerfile")
	if err != nil {
		t.Fatal(err)
	}
	runtime := regexp.MustCompile(`(?s)AS runtime\n(.*?)\n\nFROM `).FindStringSubmatch(string(cf))
	if runtime == nil {
		t.Fatal("no runtime stage in bootloader/Containerfile")
	}
	install := regexp.MustCompile(`apt-get "\$ca" install -y --no-install-recommends ([^;]*);`).FindStringSubmatch(runtime[1])
	if install == nil || !strings.Contains(" "+install[1]+" ", " ca-certificates ") {
		t.Errorf("the runtime stage does not install ca-certificates: %v", install)
	}
	list, err := os.ReadFile("../../bootloader/distribution-packages.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^ca-certificates \S+$`).Match(list) {
		t.Error("bootloader/distribution-packages.txt does not list ca-certificates")
	}
}
