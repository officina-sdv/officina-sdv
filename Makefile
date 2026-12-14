# SPDX-FileCopyrightText: 2026 The Officina SDV Authors
# SPDX-License-Identifier: Apache-2.0
#
# Developer and CI entry points. Every target that backs an offline check runs
# exactly the command of the matching job in .github/workflows/ci.yml.

SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

GO ?= go
REPO_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
LOCK ?= charts/officina-sdv/components.lock.yaml

# Root of the tree that `make lint` checks. The lint check's own test points
# it at the failing-lint fixtures.
LINT_ROOT ?= $(REPO_ROOT)

# Optional file that receives the check result as JSON.
RESULT ?=
RESULT_FLAG := $(if $(RESULT),--result $(RESULT),)

# Commit range for the sign-off check (the pull request range in CI).
RANGE ?=
RANGE_FLAG := $(if $(RANGE),--range $(RANGE),)

# Tools installed from the lock with `lock-tool --install ... --bin .tools/bin`
# (as the CI jobs do) come first on PATH.
export PATH := $(REPO_ROOT)/.tools/bin:$(PATH)

# Runs one registered offline check against the working tree.
CHECK := $(GO) run ./conformance/lab check

# Tool binaries. `make lint` verifies each version against the component lock.
GOLANGCI_LINT ?= golangci-lint
YAMLLINT ?= yamllint
ANSIBLE_LINT ?= ansible-lint
TOFU ?= tofu
LOCK_TOOL := $(REPO_ROOT)/.tools/lock-tool

# Refuses maintainer-only targets in public CI.
define refuse_in_ci
	@if [ "$${CI:-}" = "true" ]; then echo "$(1): refused with CI=true (maintainer target, test lab only)" >&2; exit 1; fi
endef

.PHONY: help
help: ## List the targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | sed 's/:.*## /\t/' | sort

##@ Offline checks

.PHONY: lint
lint: ## Run golangci-lint, yamllint, ansible-lint and tofu validate
	@$(GO) build -o $(LOCK_TOOL) ./conformance/lockcheck/cmd/lock-tool
	@root="$(abspath $(LINT_ROOT))"; lock="$(abspath $(LOCK))"; fail=0; \
	pinned() { local tool="$$1"; shift; "$(LOCK_TOOL)" --verify "$$tool" --lock "$$lock" -- "$$@" >/dev/null; }; \
	report() { if [ "$$2" -eq 0 ]; then echo "lint: ok: $$1"; else echo "lint: FAILED: $$1"; fail=1; fi; }; \
	rc=0; pinned golangci-lint $(GOLANGCI_LINT) version || rc=$$?; \
	if [ "$$rc" -eq 0 ] && [ -f "$$root/go.mod" ]; then \
	  (cd "$$root" && $(GOLANGCI_LINT) run --config "$(REPO_ROOT)/.golangci.yml" ./...) || rc=$$?; \
	fi; report golangci-lint "$$rc"; \
	rc=0; pinned yamllint $(YAMLLINT) --version || rc=$$?; \
	if [ "$$rc" -eq 0 ]; then \
	  (cd "$$root" && $(YAMLLINT) --strict -c "$(REPO_ROOT)/.yamllint.yaml" .) || rc=$$?; \
	fi; report yamllint "$$rc"; \
	rc=0; pinned ansible-lint $(ANSIBLE_LINT) --version || rc=$$?; \
	if [ "$$rc" -eq 0 ] && [ -d "$$root/bootloader/ansible" ] && \
	   [ -n "$$(find "$$root/bootloader/ansible" \( -name '*.yml' -o -name '*.yaml' \) -print -quit)" ]; then \
	  (cd "$$root/bootloader/ansible" && $(ANSIBLE_LINT) --nocolor -c "$(REPO_ROOT)/.ansible-lint" .) || rc=$$?; \
	fi; report ansible-lint "$$rc"; \
	rc=0; pinned opentofu $(TOFU) version || rc=$$?; \
	if [ "$$rc" -eq 0 ] && [ -d "$$root/bootloader/tofu" ]; then \
	  for dir in $$(find "$$root/bootloader/tofu" -name '.terraform' -prune -o -name '*.tf' -printf '%h\n' | sort -u); do \
	    echo "tofu validate $$dir"; \
	    out="$$(cd "$$dir" && $(TOFU) init -backend=false -input=false -no-color 2>&1)" || { echo "$$out"; rc=1; continue; }; \
	    (cd "$$dir" && $(TOFU) validate -no-color) || rc=1; \
	  done; \
	fi; report opentofu "$$rc"; \
	if [ "$$fail" -ne 0 ]; then exit 1; fi

.PHONY: lint-tools
# The hosted lint job runs this install with the Python of its runner (3.12 on
# ubuntu-24.04). `make lint-tools PYTHON=python3.12` tries the hashed
# requirements against that version before a push; `make lint` then uses the
# installed tools, which come first on PATH.
PYTHON ?= python3
lint-tools: ## Install the lint tools from the component lock, as the CI lint job does (PYTHON=python3.12)
	$(GO) run ./conformance/lockcheck/cmd/lock-tool --install golangci-lint yamllint ansible-lint opentofu --python "$(PYTHON)" --bin .tools/bin --lock "$(LOCK)"

.PHONY: unit
unit: ## Run the Go unit tests, with at least 80 % line coverage for the core services
	$(CHECK) ci.unit $(RESULT_FLAG)

.PHONY: schemas
schemas: ## Validate the public schemas and every fixture against them
	$(CHECK) ci.schemas $(RESULT_FLAG)

.PHONY: spdx
spdx: ## Check the licence header of every tracked file
	$(CHECK) ci.spdx $(RESULT_FLAG)

.PHONY: chart-deps
# The dependency archives (and the OCI manifests next to the lock) are
# committed, so the checks and Argo CD render offline from Git. After a
# dependency changes in a Chart.yaml or the lock, run this and commit the
# result; ci.lockcheck fails on an archive that is missing, uncommitted or
# not the locked one.
chart-deps: ## Download the locked chart dependency archives to commit after a dependency change
	@$(GO) build -o $(LOCK_TOOL) ./conformance/lockcheck/cmd/lock-tool
	@charts="$$(grep -l '^dependencies:' charts/*/Chart.yaml charts/platform/*/Chart.yaml 2>/dev/null | xargs -r -n1 dirname)"; \
	if [ -n "$$charts" ]; then "$(LOCK_TOOL)" --chart-deps --lock "$(LOCK)" --cache .tools/charts $$charts; fi

.PHONY: charts
charts: ## Lint and render every chart and validate the output
	$(CHECK) ci.charts $(RESULT_FLAG)

.PHONY: policy-tests
# After the check, the Go test of the same run also asserts the cases the
# admission design depends on, the settings of the rendered policies and that
# no tool contacts a public signing service. `make unit` skips that test,
# with the reason, where the locked tools are not installed; here a missing
# tool fails it.
policy-tests: ## Run the admission policy tests
	@$(GO) build -o $(LOCK_TOOL) ./conformance/lockcheck/cmd/lock-tool
	@"$(LOCK_TOOL)" --addon-archives .tools/addons --lock "$(LOCK)"
	@$(GO) run ./bootloader/cmd/addon-render --lock "$(LOCK)" --archives .tools/addons --out .tools/addons/rendered.yaml
	$(CHECK) ci.policy-tests $(RESULT_FLAG)
	OFFICINA_POLICY_TESTS=required $(GO) test -count=1 -run '^TestAdmissionPolicies$$' ./conformance/checks/ci/policytests/

.PHONY: lockcheck
lockcheck: ## Check the component lock, its SBOMs, the licence approvals and the committed chart dependencies
	$(CHECK) ci.lockcheck $(RESULT_FLAG)

.PHONY: exceptions
exceptions: ## Check the bootstrap, vulnerability and managed-secret lists
	$(CHECK) ci.exceptions $(RESULT_FLAG)

.PHONY: repro
repro: ## Build the project images twice and compare the digests
	$(CHECK) ci.repro $(RESULT_FLAG)

.PHONY: docs-commands
docs-commands: ## Check that every documented command is registered
	$(CHECK) ci.docs-commands $(RESULT_FLAG)

.PHONY: signoff
signoff: ## Check the sign-off line of every commit in the range
	$(CHECK) ci.signoff $(RANGE_FLAG) $(RESULT_FLAG)

##@ Bill of materials and images

.PHONY: bom
bom: ## Generate the bill of materials in docs/bom/ from the lock and the licence approvals
	$(GO) run ./conformance/lockcheck/cmd/bom --lock $(LOCK) --approvals licence-approvals.yaml --out docs/bom

.PHONY: argocd-inclusions
argocd-inclusions: ## Generate Argo CD's watch list from its controller's ClusterRole files
	$(GO) run ./conformance/checks/ci/charts/cmd/argocd-inclusions

.PHONY: licence-inventory
licence-inventory: ## Rewrite the deployer's snapshot package licences in bootloader/licences/inventory.yaml (SBOM=<SPDX SBOM of the deployer image>)
	@[ -n "$(SBOM)" ] || { echo "licence-inventory: give SBOM=<SPDX SBOM of the deployer image built from this commit>" >&2; exit 2; }
	$(GO) run ./conformance/lockcheck/cmd/licence-inventory --sbom $(SBOM)

.PHONY: images
images: ## Build the project images locally (no push)
	$(CHECK) ci.repro --build-only $(RESULT_FLAG)

.PHONY: skeleton-image
skeleton-image: ## Build the deployer skeleton image and push it to the VM lab registry
	ci/skeleton-image.sh

.PHONY: deployer-image
deployer-image: ## Build the deployer image and push it by digest to a local registry (REGISTRY, default localhost:5000)
	REGISTRY="$${REGISTRY:-localhost:5000}" ci/skeleton-image.sh

##@ Maintainer targets (test lab only, never public CI)

.PHONY: release-images
release-images: ## Build, push, sign and attest officina-handshake and officina-sweeper
	$(call refuse_in_ci,release-images)
	ci/release/release-images.sh

.PHONY: pin-images
pin-images: ## Pin the released project images in the lock
	$(call refuse_in_ci,pin-images)
	ci/release/pin-images.sh

.PHONY: release-deployer
release-deployer: ## Build, push, sign and attest officina-bootloader from the pinning commit
	$(call refuse_in_ci,release-deployer)
	ci/release/release-deployer.sh

.PHONY: pin-deployer
pin-deployer: ## Pin the released deployer image in the lock and the release notes
	$(call refuse_in_ci,pin-deployer)
	ci/release/pin-deployer.sh

.PHONY: prescan
prescan: ## Scan every locked image digest for critical findings (maintainer workstation)
	$(call refuse_in_ci,prescan)
	$(GO) run ./conformance/lockcheck/cmd/prescan --lock $(LOCK) --exceptions charts/officina-sdv/vulnerability-exceptions.yaml
