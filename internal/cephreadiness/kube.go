// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package cephreadiness

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	ClusterPath       = "/apis/ceph.rook.io/v1/namespaces/rook-ceph/cephclusters/rook-ceph"
	DeploymentsPath   = "/apis/apps/v1/namespaces/rook-ceph/deployments?labelSelector=app%3Drook-ceph-osd&limit=17"
	ReceiptAnnotation = "officina-sdv.github.io/ceph-readiness"
)

// Device is the independently configured node and its single storage device.
type Device struct {
	Node   string `json:"node"`
	Device string `json:"device"`
}

// ObserverConfig binds observations to desired configuration, never sampled membership.
type ObserverConfig struct {
	Policy    Policy   `json:"policy"`
	Devices   []Device `json:"devices"`
	CephImage string   `json:"cephImage"`
}

// API permits only bounded reads and the one receipt patch used by this package.
type API interface {
	Get(context.Context, string) ([]byte, error)
	Patch(context.Context, string, []byte) error
}

// Snapshot records independent Kubernetes identity and desired membership.
type Snapshot struct {
	Policy          Policy
	State           State
	ResourceVersion string
	HasAnnotations  bool
	Receipt         []byte
	Annotations     map[string]string
	fingerprint     [32]byte
}

// StorePath addresses the one configured object store after name validation.
func StorePath(name string) string {
	return "/apis/ceph.rook.io/v1/namespaces/rook-ceph/cephobjectstores/" + name
}

func metadata(p *projection, obj map[string]any, name, kind string) map[string]any {
	m := p.object(obj["metadata"])
	if p.text(obj["kind"]) != kind || p.text(obj["apiVersion"]) != "ceph.rook.io/v1" || p.text(m["namespace"]) != "rook-ceph" || p.text(m["name"]) != name || m["deletionTimestamp"] != nil {
		p.err = errors.New("unexpected resource identity")
	}
	return m
}

// ReadSnapshot reads a fixed set of bounded objects; pagination is a refusal, not a retry.
func ReadSnapshot(ctx context.Context, api API, cfg ObserverConfig) (Snapshot, error) {
	var out Snapshot
	if !storeName.MatchString(cfg.Policy.Store) || cfg.CephImage == "" || len(cfg.Devices) < 3 || len(cfg.Devices) > MaxOSDs {
		return out, errors.New("invalid observer configuration")
	}
	desired := map[string]string{}
	for _, d := range cfg.Devices {
		if !storeName.MatchString(d.Node) || d.Device == "" || desired[d.Node] != "" {
			return out, errors.New("invalid desired nodes")
		}
		desired[d.Node] = d.Device
	}
	paths := []string{ClusterPath, StorePath(cfg.Policy.Store), DeploymentsPath}
	objects := make([]map[string]any, 3)
	for i, path := range paths {
		data, err := api.Get(ctx, path)
		if err != nil {
			return out, errors.New("readiness resource read failed")
		}
		objects[i], err = rawObject(data)
		if err != nil {
			return out, err
		}
	}
	p := projection{}
	cluster, store, list := objects[0], objects[1], objects[2]
	cm := metadata(&p, cluster, "rook-ceph", "CephCluster")
	sm := metadata(&p, store, cfg.Policy.Store, "CephObjectStore")
	cs := p.object(cluster["status"])
	ss := p.object(store["status"])
	ceph := p.object(cs["ceph"])
	out.State = State{Identity: Identity{ClusterUID: p.text(cm["uid"]), Generation: p.number(cm["generation"]), FSID: p.text(ceph["fsid"]), StoreUID: p.text(sm["uid"]), StoreGeneration: p.number(sm["generation"])}, Ready: p.text(cs["phase"]) == "Ready" && p.text(cs["state"]) == "Created", StoreReady: p.text(ss["phase"]) == "Ready", ObservedGeneration: p.number(cs["observedGeneration"]), StoreObservedGeneration: p.number(ss["observedGeneration"])}
	health := p.text(ceph["health"])
	if health != "HEALTH_OK" && health != "HEALTH_WARN" {
		return out, errors.New("ceph status is not ready")
	}
	if err := currentHealth(ceph); err != nil {
		return out, err
	}
	out.ResourceVersion = p.text(cm["resourceVersion"])
	annotations := map[string]any{}
	if cm["annotations"] != nil {
		annotations = p.object(cm["annotations"])
		out.HasAnnotations = true
	}
	out.Annotations = map[string]string{}
	for key, raw := range annotations {
		value, ok := raw.(string)
		if !ok {
			return out, errors.New("invalid annotation value")
		}
		out.Annotations[key] = value
	}
	spec := p.object(cluster["spec"])
	version := p.object(spec["cephVersion"])
	if p.text(version["image"]) != cfg.CephImage {
		return out, errors.New("ceph image identity differs")
	}
	storage := p.object(spec["storage"])
	if p.boolean(storage["useAllNodes"]) || p.boolean(storage["useAllDevices"]) {
		return out, errors.New("unbounded desired storage")
	}
	nodes := p.array(storage["nodes"], MaxOSDs)
	matched := map[string]bool{}
	for _, v := range nodes {
		node := p.object(v)
		name := p.text(node["name"])
		devices := p.array(node["devices"], 1)
		if len(devices) != 1 || matched[name] || desired[name] == "" {
			return out, errors.New("desired storage mismatch")
		}
		if p.text(p.object(devices[0])["name"]) != desired[name] {
			return out, errors.New("desired device mismatch")
		}
		matched[name] = true
	}
	if len(matched) != len(desired) {
		return out, errors.New("incomplete desired storage")
	}
	lm := p.object(list["metadata"])
	if v, ok := lm["continue"]; ok && v != "" {
		return out, errors.New("OSD topology exceeds single page")
	}
	items := p.array(list["items"], MaxOSDs)
	if len(items) != len(desired) {
		return out, errors.New("OSD topology count differs")
	}
	matched = map[string]bool{}
	ids := map[int]bool{}
	type member struct {
		ID           int
		UID          string
		Generation   int64
		Node, Device string
	}
	members := []member{}
	for _, v := range items {
		d := p.object(v)
		m := p.object(d["metadata"])
		sp := p.object(d["spec"])
		status := p.object(d["status"])
		selector := p.object(p.object(sp["selector"])["matchLabels"])
		idText := p.text(selector["ceph-osd-id"])
		id, err := strconv.Atoi(idText)
		if err != nil || id < 0 || strconv.Itoa(id) != idText || ids[id] || p.text(selector["app"]) != "rook-ceph-osd" || p.text(selector["rook_cluster"]) != "rook-ceph" {
			return out, errors.New("invalid declared OSD identity")
		}
		if p.text(m["name"]) != "rook-ceph-osd-"+idText || p.text(m["namespace"]) != "rook-ceph" || m["deletionTimestamp"] != nil || p.text(m["uid"]) == "" {
			return out, errors.New("invalid OSD deployment")
		}
		owners := p.array(m["ownerReferences"], 8)
		ownerOK := false
		for _, v := range owners {
			o := p.object(v)
			if o["controller"] == true && o["uid"] == out.State.Identity.ClusterUID && o["kind"] == "CephCluster" && o["name"] == "rook-ceph" && o["apiVersion"] == "ceph.rook.io/v1" {
				ownerOK = true
			}
		}
		if !ownerOK {
			return out, errors.New("OSD owner differs")
		}
		pod := p.object(p.object(sp["template"])["spec"])
		node := p.text(p.object(pod["nodeSelector"])["kubernetes.io/hostname"])
		if desired[node] == "" || matched[node] {
			return out, errors.New("OSD node differs")
		}
		containers := p.array(pod["containers"], 16)
		found := false
		for _, v := range containers {
			container := p.object(v)
			if container["name"] != "osd" {
				continue
			}
			if found {
				return out, errors.New("duplicate OSD container")
			}
			found = true
			values := map[string]string{}
			for _, v := range p.array(container["env"], 128) {
				e := p.object(v)
				name := p.text(e["name"])
				if name != "ROOK_BLOCK_PATH" && name != "ROOK_OSD_ID" {
					continue
				}
				if _, ok := values[name]; ok {
					return out, errors.New("duplicate OSD binding")
				}
				if e["valueFrom"] != nil {
					return out, errors.New("indirect OSD binding")
				}
				values[name] = p.text(e["value"])
			}
			if values["ROOK_BLOCK_PATH"] != desired[node] || values["ROOK_OSD_ID"] != idText {
				return out, errors.New("OSD device identity differs")
			}
		}
		if !found {
			return out, errors.New("missing OSD container")
		}
		generation := p.number(m["generation"])
		members = append(members, member{id, p.text(m["uid"]), generation, node, desired[node]})
		if generation < 1 || p.number(status["observedGeneration"]) != generation || p.number(sp["replicas"]) != 1 {
			return out, errors.New("OSD deployment not reconciled")
		}
		for _, key := range []string{"replicas", "updatedReplicas", "readyReplicas", "availableReplicas"} {
			if p.number(status[key]) != 1 {
				return out, errors.New("OSD deployment not available")
			}
		}
		matched[node] = true
		ids[id] = true
		out.Policy.ExpectedOSDs = append(out.Policy.ExpectedOSDs, id)
	}
	if p.err != nil {
		return out, p.err
	}
	if err := validState(out.State); err != nil {
		return out, err
	}
	expected := out.Policy.ExpectedOSDs
	out.Policy = cfg.Policy
	out.Policy.DesiredDevices = cfg.Devices
	out.Policy.ExpectedOSDs = expected
	sort.Ints(out.Policy.ExpectedOSDs)
	if _, err := policyHash(out.Policy); err != nil {
		return out, err
	}
	sort.Slice(members, func(i, j int) bool { return members[i].ID < members[j].ID })
	canonical, err := json.Marshal([]any{out.State, out.Policy, out.ResourceVersion, ceph["health"], ceph["details"], members})
	if err != nil {
		return out, err
	}
	out.fingerprint = sha256.Sum256(canonical)
	return out, nil
}

// currentHealth refuses operational findings even while an older receipt is fresh.
func currentHealth(ceph map[string]any) error {
	health, _ := ceph["health"].(string)
	details, ok := ceph["details"].(map[string]any)
	if health == "HEALTH_OK" && (ceph["details"] == nil || ok && len(details) == 0) {
		return nil
	}
	if health != "HEALTH_WARN" || !ok || len(details) < 1 || len(details) > 2 {
		return errors.New("invalid current health details")
	}
	for name, raw := range details {
		if name != "AUTH_INSECURE_KEYS_ALLOWED" && name != "AUTH_INSECURE_KEYS_CREATABLE" {
			return errors.New("current operational warning")
		}
		d, ok := raw.(map[string]any)
		if !ok || len(d) != 2 {
			return errors.New("malformed current warning")
		}
		message, ok := d["message"].(string)
		if !ok || len(message) == 0 || len(message) > 4096 || d["severity"] != "HEALTH_WARN" {
			return errors.New("malformed current warning")
		}
	}
	return nil
}

// Cycle samples once and publishes only against the unchanged resource incarnation.
// A failure leaves the previous receipt to expire; it never refreshes old success.
type Cycle struct {
	API    API
	Config ObserverConfig
	Sample func(context.Context) (Sample, error)
	Now    func() time.Time
}

func (c Cycle) Once(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(SampleDeadlineSeconds)*time.Second)
	defer cancel()
	before, err := ReadSnapshot(ctx, c.API, c.Config)
	if err != nil {
		return err
	}
	sample, err := c.Sample(ctx)
	if err != nil {
		return errors.New("ceph sample failed")
	}
	receipt, err := Observe(before.Policy, before.State, sample)
	if err != nil {
		return err
	}
	after, err := ReadSnapshot(ctx, c.API, c.Config)
	if err != nil {
		return err
	}
	if before.fingerprint != after.fingerprint || !reflect.DeepEqual(before.Policy, after.Policy) {
		return errors.New("readiness resources changed during observation")
	}
	data, err := EncodeScalars(receipt)
	if err != nil {
		return err
	}
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	if _, err = CheckScalars(after.Policy, after.State, data, now); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return errors.New("readiness cycle deadline exceeded")
	}
	// One optimistic patch replaces the annotation map, preserving unrelated
	// keys and removing every previous owned key before adding the new receipt.
	annotations := map[string]string{}
	for key, value := range after.Annotations {
		if key != ReceiptAnnotation && !strings.HasPrefix(key, ScalarPrefix) {
			annotations[key] = value
		}
	}
	for key, value := range data {
		annotations[key] = value
	}
	patch, _ := json.Marshal([]map[string]any{{"op": "test", "path": "/metadata/uid", "value": after.State.Identity.ClusterUID}, {"op": "test", "path": "/metadata/resourceVersion", "value": after.ResourceVersion}, {"op": "add", "path": "/metadata/annotations", "value": annotations}})
	if len(patch) > MaxReceiptBytes+4096 {
		return errors.New("receipt patch exceeds envelope")
	}
	if err = c.API.Patch(ctx, ClusterPath, patch); err != nil {
		return fmt.Errorf("readiness receipt publication failed")
	}
	return nil
}
