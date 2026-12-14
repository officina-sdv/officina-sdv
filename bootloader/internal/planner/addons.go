// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package planner

import (
	"bufio"
	"bytes"
	"fmt"
	"path"
	"regexp"
	"strings"
)

// addonStage is the stage that applies the cluster add-ons.
const addonStage = "stage1"

var (
	versionRe = regexp.MustCompile(`^v[0-9]+((alpha|beta)[0-9]+)?$`)
	hunkRe    = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)
)

type addonFile struct {
	resource       string
	sawOld, sawNew bool
	oldEmpty       bool
	newEmpty       bool
}

// addonChanges reads a `kubectl diff` of the rendered add-on manifests; the
// file names are <group>.<version>.<Kind>.<namespace>.<name>.
func addonChanges(diff []byte) ([]InfraChange, error) {
	var files []*addonFile
	var cur *addonFile
	sc := bufio.NewScanner(bytes.NewReader(diff))
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "diff "):
			fields := strings.Fields(line)
			if len(fields) < 2 {
				return nil, fmt.Errorf("add-on diff: malformed line %q", line)
			}
			res, err := addonResource(path.Base(fields[len(fields)-1]))
			if err != nil {
				return nil, err
			}
			cur = &addonFile{resource: res, oldEmpty: true, newEmpty: true}
			files = append(files, cur)
		case cur != nil && strings.HasPrefix(line, "@@"):
			m := hunkRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			if m[1] != "0" || m[2] != "0" {
				cur.oldEmpty = false
			}
			if m[3] != "0" || m[4] != "0" {
				cur.newEmpty = false
			}
			cur.sawOld, cur.sawNew = true, true
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	out := make([]InfraChange, 0, len(files))
	for _, f := range files {
		if !f.sawOld {
			continue
		}
		c := InfraChange{Stage: addonStage, Resource: f.resource, Action: ActionUpdate, Reason: "rendered add-on manifest differs from the cluster"}
		switch {
		case f.oldEmpty && !f.newEmpty:
			c.Action, c.Reason = ActionCreate, "new add-on object"
		case f.newEmpty && !f.oldEmpty:
			c.Action, c.Reason = ActionDelete, "no longer rendered by the add-ons"
		}
		out = append(out, c)
	}
	return out, nil
}

// addonResource turns a kubectl diff file name into Kind/[namespace/]name.
func addonResource(file string) (string, error) {
	parts := strings.Split(file, ".")
	for i := 0; i+3 < len(parts); i++ {
		if !versionRe.MatchString(parts[i]) || parts[i+1] == "" || parts[i+1][0] < 'A' || parts[i+1][0] > 'Z' {
			continue
		}
		kind, ns, name := parts[i+1], parts[i+2], strings.Join(parts[i+3:], ".")
		if name == "" {
			break
		}
		if ns == "" {
			return kind + "/" + name, nil
		}
		return kind + "/" + ns + "/" + name, nil
	}
	return "", fmt.Errorf("add-on diff: cannot read the object of file %q", file)
}
