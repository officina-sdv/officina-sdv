// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package lockcheck

import (
	_ "embed"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
)

//go:embed osi-licences.txt
var osiList string

var (
	osiOnce sync.Once
	osiSet  map[string]bool
)

// IsOSIApproved reports whether an SPDX licence identifier is on the pinned
// list of OSI-approved licences. A trailing "+" ("or later") is ignored.
func IsOSIApproved(id string) bool {
	osiOnce.Do(func() {
		osiSet = map[string]bool{}
		for line := range strings.Lines(osiList) {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				osiSet[line] = true
			}
		}
	})
	return osiSet[strings.TrimSuffix(id, "+")]
}

var gplPattern = regexp.MustCompile(`^A?GPL-`)

// IsGPL reports whether an SPDX identifier belongs to the GPL or AGPL family,
// which needs an approval. LGPL identifiers do not.
func IsGPL(id string) bool { return gplPattern.MatchString(id) }

// licence expression tree
type node struct {
	op       string // "AND", "OR" or "" for a leaf
	id       string // leaf: licence identifier
	with     string // leaf: exception after WITH
	children []*node
}

func tokenize(expr string) []string {
	var toks []string
	cur := strings.Builder{}
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for _, r := range expr {
		switch r {
		case '(', ')':
			flush()
			toks = append(toks, string(r))
		case ' ', '\t', '\n', '\r':
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return toks
}

type parser struct {
	toks []string
	pos  int
}

func (p *parser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *parser) next() string {
	t := p.peek()
	p.pos++
	return t
}

func isOperator(t string) bool {
	switch strings.ToUpper(t) {
	case "AND", "OR", "WITH":
		return true
	}
	return false
}

func (p *parser) parseOr() (*node, error) {
	first, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	n := &node{op: "OR", children: []*node{first}}
	for strings.EqualFold(p.peek(), "OR") {
		p.next()
		c, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		n.children = append(n.children, c)
	}
	if len(n.children) == 1 {
		return first, nil
	}
	return n, nil
}

func (p *parser) parseAnd() (*node, error) {
	first, err := p.parseAtom()
	if err != nil {
		return nil, err
	}
	n := &node{op: "AND", children: []*node{first}}
	for strings.EqualFold(p.peek(), "AND") {
		p.next()
		c, err := p.parseAtom()
		if err != nil {
			return nil, err
		}
		n.children = append(n.children, c)
	}
	if len(n.children) == 1 {
		return first, nil
	}
	return n, nil
}

func (p *parser) parseAtom() (*node, error) {
	t := p.next()
	switch {
	case t == "":
		return nil, fmt.Errorf("unexpected end of expression")
	case t == "(":
		n, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.next() != ")" {
			return nil, fmt.Errorf("missing closing parenthesis")
		}
		return n, nil
	case t == ")" || isOperator(t):
		return nil, fmt.Errorf("unexpected %q", t)
	}
	leaf := &node{id: t}
	if strings.EqualFold(p.peek(), "WITH") {
		p.next()
		exc := p.next()
		if exc == "" || exc == "(" || exc == ")" || isOperator(exc) {
			return nil, fmt.Errorf("WITH needs an exception identifier")
		}
		leaf.with = exc
	}
	return leaf, nil
}

func parseLicence(expr string) (*node, error) {
	p := &parser{toks: tokenize(expr)}
	if len(p.toks) == 0 {
		return nil, fmt.Errorf("empty licence expression")
	}
	n, err := p.parseOr()
	if err != nil {
		return nil, fmt.Errorf("licence expression %q: %w", expr, err)
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("licence expression %q: unexpected %q", expr, p.peek())
	}
	return n, nil
}

func appendUnique(dst []string, src ...string) []string {
	for _, s := range src {
		if !slices.Contains(dst, s) {
			dst = append(dst, s)
		}
	}
	return dst
}

func (n *node) elect() Election {
	switch n.op {
	case "":
		e := Election{Elected: n.id}
		if n.with != "" {
			e.Elected += " WITH " + n.with
		}
		if !IsOSIApproved(n.id) {
			e.NonOSI = []string{n.id}
		}
		if IsGPL(n.id) {
			e.NeedsApproval = []string{n.id}
		}
		return e
	case "AND":
		var e Election
		parts := make([]string, 0, len(n.children))
		complete := true
		for _, c := range n.children {
			ce := c.elect()
			if ce.Elected == "" {
				complete = false
			}
			parts = append(parts, ce.Elected)
			e.NeedsApproval = appendUnique(e.NeedsApproval, ce.NeedsApproval...)
			e.NonOSI = appendUnique(e.NonOSI, ce.NonOSI...)
		}
		if complete {
			e.Elected = strings.Join(parts, " AND ")
		}
		return e
	default: // OR: the first alternative that is OSI-approved and needs no approval.
		alts := make([]Election, 0, len(n.children))
		for _, c := range n.children {
			ce := c.elect()
			if ce.Elected != "" && len(ce.NonOSI) == 0 && len(ce.NeedsApproval) == 0 {
				return Election{Elected: ce.Elected}
			}
			alts = append(alts, ce)
		}
		// No free alternative: the OSI-approved ones need an approval; if
		// there are none, the group is not OSI-approved.
		var e Election
		for _, a := range alts {
			if len(a.NonOSI) == 0 {
				e.NeedsApproval = appendUnique(e.NeedsApproval, a.NeedsApproval...)
			}
		}
		if len(e.NeedsApproval) == 0 {
			for _, a := range alts {
				e.NonOSI = appendUnique(e.NonOSI, a.NonOSI...)
			}
		}
		return e
	}
}

// ElectLicence evaluates an SPDX licence expression. AND parts are checked one
// by one; an OR group elects its first alternative that is OSI-approved and not
// GPL or AGPL. When an OR group has no such alternative, its OSI-approved GPL
// alternatives need an approval and no licence is elected.
func ElectLicence(expr string) (Election, error) {
	n, err := parseLicence(expr)
	if err != nil {
		return Election{}, err
	}
	return n.elect(), nil
}

// sameExpression compares two licence expressions ignoring whitespace.
func sameExpression(a, b string) bool {
	return strings.Join(tokenize(a), " ") == strings.Join(tokenize(b), " ")
}
