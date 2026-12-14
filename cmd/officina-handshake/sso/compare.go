// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"reflect"
	"slices"
	"sort"
)

// The admin API returns lists in its own order and leaves empty lists out;
// the comparisons below ignore both, so a second run changes nothing.

func sorted(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	c := slices.Clone(s)
	slices.Sort(c)
	return c
}

func sortedMap(m map[string][]string) map[string][]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string][]string, len(m))
	for k, v := range m {
		out[k] = sorted(v)
	}
	return out
}

func sameClient(a, b Client) bool {
	norm := func(c Client) Client {
		c.RedirectURIs, c.DefaultScopes = sorted(c.RedirectURIs), sorted(c.DefaultScopes)
		c.ServiceAccountRealmRoles = sorted(c.ServiceAccountRealmRoles)
		c.ServiceAccountClientRoles = sortedMap(c.ServiceAccountClientRoles)
		return c
	}
	return reflect.DeepEqual(norm(a), norm(b))
}

func sameGroup(a, b Group) bool {
	norm := func(g Group) Group {
		g.RealmRoles, g.ClientRoles = sorted(g.RealmRoles), sortedMap(g.ClientRoles)
		return g
	}
	return reflect.DeepEqual(norm(a), norm(b))
}

func sameRealm(a, b Realm) bool {
	norm := func(r Realm) Realm {
		r.Roles = sorted(r.Roles)
		r.Scopes = slices.Clone(r.Scopes)
		sort.Slice(r.Scopes, func(i, j int) bool { return r.Scopes[i].Name < r.Scopes[j].Name })
		if len(r.Scopes) == 0 {
			r.Scopes = nil
		}
		r.ClientPolicies = slices.Clone(r.ClientPolicies)
		sort.Slice(r.ClientPolicies, func(i, j int) bool { return r.ClientPolicies[i].Name < r.ClientPolicies[j].Name })
		for i := range r.ClientPolicies {
			r.ClientPolicies[i].Conditions = sorted(r.ClientPolicies[i].Conditions)
		}
		if len(r.ClientPolicies) == 0 {
			r.ClientPolicies = nil
		}
		return r
	}
	return reflect.DeepEqual(norm(a), norm(b))
}
