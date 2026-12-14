// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package schemas exposes the deployer's public JSON schemas to the
// conformance suite and the repository tooling. The schemas themselves live in
// the deployer's internal schemas package, which is their single source.
package schemas

import "github.com/officina-sdv/officina-sdv/bootloader/internal/schemas"

// Violation is one reason why a document does not match a schema.
type Violation = schemas.Violation

// ValidationError lists every violation found in a document.
type ValidationError = schemas.ValidationError

var (
	// Names returns the names of the public schemas.
	Names = schemas.Names
	// Raw returns a schema document as embedded.
	Raw = schemas.Raw
	// Validate validates a decoded value against a schema.
	Validate = schemas.Validate
	// ValidateJSON validates a JSON document against a schema.
	ValidateJSON = schemas.ValidateJSON
	// ValidateYAML validates a YAML document against a schema.
	ValidateYAML = schemas.ValidateYAML
	// ValidateDefJSON validates a JSON document against a definition of a schema.
	ValidateDefJSON = schemas.ValidateDefJSON
	// DecodeJSON decodes JSON into the form the validator expects.
	DecodeJSON = schemas.DecodeJSON
	// DecodeYAML decodes YAML into the form the validator expects.
	DecodeYAML = schemas.DecodeYAML
	// Violations returns the violations carried by an error.
	Violations = schemas.Violations
)
