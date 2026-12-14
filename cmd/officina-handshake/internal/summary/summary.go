// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package summary is the summary every officina-handshake job prints: the
// number of changes and each changed object by its stable name (client ID,
// role name, group path, secret path, user, bucket), never by a generated
// identifier and never with a value. A run that changes nothing prints only
// "changes: 0", so two runs compare line by line.
package summary

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

// Kinds of objects.
const (
	Client     = "client"
	Role       = "role"
	Group      = "group"
	Secret     = "secret"
	User       = "user"
	Key        = "key"
	Bucket     = "bucket"
	Policy     = "policy"
	Project    = "project"
	Robot      = "robot"
	Realm      = "realm"
	Member     = "member"
	Permission = "permission"
	Provider   = "provider"
	Setting    = "setting"
	Account    = "account"
	Alert      = "alert"
)

// Actions on objects.
const (
	Created = "created"
	Updated = "updated"
	Deleted = "deleted"
	Rotated = "rotated"
)

// Object is one change of one object.
type Object struct {
	Kind   string
	Name   string
	Action string
}

// String returns "<action> <kind> <name>".
func (o Object) String() string { return o.Action + " " + o.Kind + " " + o.Name }

// Summary collects the changes of a job; the zero value is empty.
type Summary struct {
	objects []Object
}

// Add records a change; the same change of the same object counts once.
func (s *Summary) Add(kind, name, action string) {
	o := Object{Kind: kind, Name: name, Action: action}
	for _, have := range s.objects {
		if have == o {
			return
		}
	}
	s.objects = append(s.objects, o)
}

// Merge adds the changes of another summary.
func (s *Summary) Merge(other *Summary) {
	if other == nil {
		return
	}
	for _, o := range other.objects {
		s.Add(o.Kind, o.Name, o.Action)
	}
}

// Changes returns the number of changes.
func (s *Summary) Changes() int { return len(s.objects) }

// Objects returns the changes sorted by kind, name and action.
func (s *Summary) Objects() []Object {
	out := append([]Object(nil), s.objects...)
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Action < b.Action
	})
	return out
}

// generated matches a UUID, the identifier the identity provider, the
// registry and the secret store generate for their objects.
var generated = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

// unnamed stands in for a name that is not stable.
const unnamed = "(unnamed)"

// Write prints "changes: <n>" and one indented line per change. A change
// whose name is empty or holds a generated identifier is printed without
// it, and Write reports the mistake.
func (s *Summary) Write(w io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "changes: %d\n", s.Changes())
	var bad []string
	for _, o := range s.Objects() {
		if strings.TrimSpace(o.Name) == "" || generated.MatchString(o.Name) {
			bad = append(bad, o.Action+" "+o.Kind)
			o.Name = unnamed
		}
		b.WriteString("  " + o.String() + "\n")
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return err
	}
	if len(bad) > 0 {
		return errors.New("summary: changes without a stable name: " + strings.Join(bad, ", "))
	}
	return nil
}
