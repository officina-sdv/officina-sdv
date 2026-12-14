// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

// Package kube is the handshake's minimal Kubernetes client, with the job's
// service-account token: Secrets (sso.SecretTarget), the consumers' rollout
// restarts and the External Secrets deliveries (rotation.Cluster), and the
// identity provider's database login roles (rotation.Database). Errors name
// the object and the status, never a value.
package kube

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/alerts"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/rotation"
	"github.com/officina-sdv/officina-sdv/cmd/officina-handshake/sso"
)

// The identity provider's database cluster.
const (
	dbNamespace = "keycloak"
	dbCluster   = "keycloak-db"
)

// Client reaches the Kubernetes API.
type Client struct {
	APIServer string
	Token     string
	HTTP      *http.Client
	// Poll is the interval of the waits; five seconds when zero.
	Poll time.Duration
	// Now is the clock; time.Now when nil.
	Now func() time.Time
}

var (
	_ sso.SecretTarget  = (*Client)(nil)
	_ rotation.Cluster  = (*Client)(nil)
	_ rotation.Database = (*Client)(nil)
)

// StatusError is an error response of the API server.
type StatusError struct {
	Method, Path string
	Status       int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("kubernetes %s %s: %d %s", e.Method, e.Path, e.Status, http.StatusText(e.Status))
}

func notFound(err error) bool {
	var s *StatusError
	return errors.As(err, &s) && s.Status == http.StatusNotFound
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) do(ctx context.Context, method, path, contentType string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.APIServer, "/")+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	if rd != nil {
		if contentType == "" {
			contentType = "application/json"
		}
		req.Header.Set("Content-Type", contentType)
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("kubernetes %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return &StatusError{Method: method, Path: path, Status: resp.StatusCode}
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("kubernetes %s %s: response: %w", method, path, err)
		}
	}
	return nil
}

// wait polls cond until it reports done, the context ends or ten minutes
// pass.
func (c *Client) wait(ctx context.Context, what string, cond func() (bool, error)) error {
	poll := c.Poll
	if poll == 0 {
		poll = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	for {
		done, err := cond()
		if err != nil {
			return err
		}
		if done {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for %s: %w", what, ctx.Err())
		case <-time.After(poll):
		}
	}
}

// --- Secrets --------------------------------------------------------------

type secretObj struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   map[string]any    `json:"metadata"`
	Type       string            `json:"type,omitempty"`
	Data       map[string][]byte `json:"data"`
}

func secretPath(ns, name string) string { return "/api/v1/namespaces/" + ns + "/secrets/" + name }

func (c *Client) secret(ctx context.Context, ns, name string) (*secretObj, error) {
	var s secretObj
	if err := c.do(ctx, http.MethodGet, secretPath(ns, name), "", nil, &s); err != nil {
		if notFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return &s, nil
}

// Secret implements sso.SecretTarget; nil when the Secret does not exist.
func (c *Client) Secret(ctx context.Context, ns, name string) (map[string]string, error) {
	s, err := c.secret(ctx, ns, name)
	if err != nil || s == nil {
		return nil, err
	}
	out := make(map[string]string, len(s.Data))
	for k, v := range s.Data {
		out[k] = string(v)
	}
	return out, nil
}

// PutSecret implements sso.SecretTarget: an Opaque Secret is created, an
// existing one keeps its type and metadata and gets the data.
func (c *Client) PutSecret(ctx context.Context, ns, name string, data map[string]string) error {
	return c.putSecret(ctx, ns, name, "Opaque", data)
}

func (c *Client) putSecret(ctx context.Context, ns, name, typ string, data map[string]string) error {
	raw := make(map[string][]byte, len(data))
	for k, v := range data {
		raw[k] = []byte(v)
	}
	have, err := c.secret(ctx, ns, name)
	if err != nil {
		return err
	}
	if have == nil {
		obj := secretObj{APIVersion: "v1", Kind: "Secret", Metadata: map[string]any{"name": name, "namespace": ns}, Type: typ, Data: raw}
		return c.do(ctx, http.MethodPost, "/api/v1/namespaces/"+ns+"/secrets", "", obj, nil)
	}
	have.Data = raw
	have.APIVersion, have.Kind = "v1", "Secret"
	return c.do(ctx, http.MethodPut, secretPath(ns, name), "", have, nil)
}

// AlertStore keeps break-glass alerts in a ConfigMap's entries and their
// Warning Events, in one namespace.
type AlertStore struct {
	C                    *Client
	Namespace, ConfigMap string
}

func (s AlertStore) path() string {
	return "/api/v1/namespaces/" + s.Namespace + "/configmaps/" + s.ConfigMap
}

// Entries returns the ConfigMap's entries; none when it does not exist.
func (s AlertStore) Entries(ctx context.Context) (map[string]string, error) {
	var cm struct {
		Data map[string]string `json:"data"`
	}
	if err := s.C.do(ctx, http.MethodGet, s.path(), "", nil, &cm); err != nil {
		if notFound(err) {
			return map[string]string{}, nil
		}
		return nil, err
	}
	if cm.Data == nil {
		cm.Data = map[string]string{}
	}
	return cm.Data, nil
}

// PutEntry sets one entry, creating the ConfigMap when it is missing.
func (s AlertStore) PutEntry(ctx context.Context, id, value string) error {
	patch := map[string]any{"data": map[string]string{id: value}}
	err := s.C.do(ctx, http.MethodPatch, s.path(), "application/merge-patch+json", patch, nil)
	if !notFound(err) {
		return err
	}
	obj := map[string]any{"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]any{"name": s.ConfigMap, "namespace": s.Namespace}, "data": map[string]string{id: value}}
	return s.C.do(ctx, http.MethodPost, "/api/v1/namespaces/"+s.Namespace+"/configmaps", "", obj, nil)
}

// CreateEvent writes the alert's Event, involving the ConfigMap; an Event
// that exists already is not an error.
func (s AlertStore) CreateEvent(ctx context.Context, e alerts.Event) error {
	ts := e.Time.UTC().Format(time.RFC3339)
	obj := map[string]any{
		"apiVersion": "v1", "kind": "Event",
		"metadata":       map[string]any{"name": e.Name, "namespace": s.Namespace},
		"involvedObject": map[string]any{"kind": "ConfigMap", "namespace": s.Namespace, "name": s.ConfigMap, "apiVersion": "v1"},
		"reason":         e.Reason, "message": e.Message, "type": e.Type,
		"source":         map[string]any{"component": "officina-handshake"},
		"firstTimestamp": ts, "lastTimestamp": ts, "count": 1,
	}
	err := s.C.do(ctx, http.MethodPost, "/api/v1/namespaces/"+s.Namespace+"/events", "", obj, nil)
	var st *StatusError
	if errors.As(err, &st) && st.Status == http.StatusConflict {
		return nil
	}
	return err
}

// ErrSecretExists is returned by CreateSecret when the Secret exists.
var ErrSecretExists = errors.New("the Secret exists")

// CreateSecret creates a Secret once; an existing one is never changed and
// is reported as ErrSecretExists.
func (c *Client) CreateSecret(ctx context.Context, ns, name, typ string, data, labels, annotations map[string]string) error {
	raw := make(map[string][]byte, len(data))
	for k, v := range data {
		raw[k] = []byte(v)
	}
	md := map[string]any{"name": name, "namespace": ns}
	if len(labels) > 0 {
		md["labels"] = labels
	}
	if len(annotations) > 0 {
		md["annotations"] = annotations
	}
	obj := secretObj{APIVersion: "v1", Kind: "Secret", Metadata: md, Type: typ, Data: raw}
	err := c.do(ctx, http.MethodPost, "/api/v1/namespaces/"+ns+"/secrets", "", obj, nil)
	var s *StatusError
	if errors.As(err, &s) && s.Status == http.StatusConflict {
		return ErrSecretExists
	}
	return err
}

// EnsureServiceAccountToken creates the service-account-token Secret
// <account>.service-account-token of a service account when it is missing,
// and reports whether it did.
func (c *Client) EnsureServiceAccountToken(ctx context.Context, ns, account string) (bool, error) {
	name := account + ".service-account-token"
	have, err := c.secret(ctx, ns, name)
	if err != nil || have != nil {
		return false, err
	}
	err = c.CreateSecret(ctx, ns, name, "kubernetes.io/service-account-token", nil, nil,
		map[string]string{"kubernetes.io/service-account.name": account})
	if errors.Is(err, ErrSecretExists) {
		return false, nil
	}
	return err == nil, err
}

// DeleteSecret implements sso.SecretTarget; a missing Secret is not an
// error.
func (c *Client) DeleteSecret(ctx context.Context, ns, name string) error {
	if err := c.do(ctx, http.MethodDelete, secretPath(ns, name), "", nil, nil); err != nil && !notFound(err) {
		return err
	}
	return nil
}

// --- workloads ------------------------------------------------------------

func workloadPath(cons rotation.Consumer) (string, error) {
	// The identity provider runs in the StatefulSet its operator names after
	// the Keycloak resource.
	kinds := map[string]string{"Deployment": "deployments", "StatefulSet": "statefulsets", "DaemonSet": "daemonsets", "Keycloak": "statefulsets"}
	plural, ok := kinds[cons.Kind]
	if !ok {
		return "", fmt.Errorf("cannot restart %s %s/%s: not a Deployment, StatefulSet or DaemonSet", cons.Kind, cons.Namespace, cons.Name)
	}
	return "/apis/apps/v1/namespaces/" + cons.Namespace + "/" + plural + "/" + cons.Name, nil
}

// RolloutRestart implements rotation.Cluster as kubectl rollout restart
// does: a new restartedAt annotation on the pod template.
func (c *Client) RolloutRestart(ctx context.Context, cons rotation.Consumer) error {
	p, err := workloadPath(cons)
	if err != nil {
		return err
	}
	patch := map[string]any{"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{
		"annotations": map[string]string{"kubectl.kubernetes.io/restartedAt": c.now().UTC().Format(time.RFC3339)}}}}}
	return c.do(ctx, http.MethodPatch, p, "application/strategic-merge-patch+json", patch, nil)
}

type workload struct {
	Metadata struct {
		Generation int64 `json:"generation"`
	} `json:"metadata"`
	Spec struct {
		Replicas *int32 `json:"replicas"`
	} `json:"spec"`
	Status struct {
		ObservedGeneration     int64  `json:"observedGeneration"`
		Replicas               int32  `json:"replicas"`
		UpdatedReplicas        int32  `json:"updatedReplicas"`
		ReadyReplicas          int32  `json:"readyReplicas"`
		AvailableReplicas      int32  `json:"availableReplicas"`
		DesiredNumberScheduled int32  `json:"desiredNumberScheduled"`
		UpdatedNumberScheduled int32  `json:"updatedNumberScheduled"`
		NumberAvailable        int32  `json:"numberAvailable"`
		CurrentRevision        string `json:"currentRevision"`
		UpdateRevision         string `json:"updateRevision"`
	} `json:"status"`
}

func (w workload) done(kind string) bool {
	if w.Status.ObservedGeneration < w.Metadata.Generation {
		return false
	}
	if kind == "DaemonSet" {
		s := w.Status
		return s.UpdatedNumberScheduled == s.DesiredNumberScheduled && s.NumberAvailable == s.DesiredNumberScheduled
	}
	want := int32(1)
	if w.Spec.Replicas != nil {
		want = *w.Spec.Replicas
	}
	s := w.Status
	if s.UpdatedReplicas != want || s.ReadyReplicas != want || s.Replicas != want {
		return false
	}
	if kind == "StatefulSet" {
		return s.UpdateRevision == "" || s.CurrentRevision == s.UpdateRevision
	}
	return s.AvailableReplicas == want
}

// WaitRollout implements rotation.Cluster.
func (c *Client) WaitRollout(ctx context.Context, cons rotation.Consumer) error {
	p, err := workloadPath(cons)
	if err != nil {
		return err
	}
	return c.wait(ctx, "the rollout of "+cons.Kind+" "+cons.Namespace+"/"+cons.Name, func() (bool, error) {
		var w workload
		if err := c.do(ctx, http.MethodGet, p, "", nil, &w); err != nil {
			return false, err
		}
		return w.done(cons.Kind), nil
	})
}

// --- External Secrets -----------------------------------------------------

type externalSecret struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		Target struct {
			Name string `json:"name"`
		} `json:"target"`
		Data []struct {
			SecretKey string `json:"secretKey"`
			RemoteRef struct {
				Key      string `json:"key"`
				Property string `json:"property"`
			} `json:"remoteRef"`
		} `json:"data"`
		DataFrom []struct {
			Extract *struct {
				Key string `json:"key"`
			} `json:"extract"`
		} `json:"dataFrom"`
	} `json:"spec"`
	Status struct {
		RefreshTime string `json:"refreshTime"`
		Conditions  []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
	} `json:"status"`
}

func (e externalSecret) path() string {
	return "/apis/external-secrets.io/v1/namespaces/" + e.Metadata.Namespace + "/externalsecrets/" + e.Metadata.Name
}

// reads reports whether the ExternalSecret reads the store key and, for a
// property read without a template, the Secret key that holds it.
func (e externalSecret) reads(key, property string) (bool, string) {
	found := false
	direct := ""
	for _, d := range e.Spec.Data {
		if d.RemoteRef.Key == key {
			found = true
			if d.RemoteRef.Property == property {
				direct = d.SecretKey
			}
		}
	}
	for _, d := range e.Spec.DataFrom {
		if d.Extract != nil && d.Extract.Key == key {
			found = true
		}
	}
	return found, direct
}

func (e externalSecret) refreshedSince(t time.Time) bool {
	at, err := time.Parse(time.RFC3339, e.Status.RefreshTime)
	if err != nil || at.Before(t.Truncate(time.Second)) {
		return false
	}
	for _, c := range e.Status.Conditions {
		if c.Type == "Ready" {
			return c.Status == "True"
		}
	}
	return false
}

// WaitDelivered implements rotation.Cluster: every ExternalSecret that
// reads the entry is asked to refresh, and the wait ends when each has
// refreshed and is ready; where a Secret key holds the value as is, it must
// hold the new value.
func (c *Client) WaitDelivered(ctx context.Context, e rotation.Entry, key, value string) error {
	storeKey := strings.TrimPrefix(e.Path, "kv/")
	var list struct {
		Items []externalSecret `json:"items"`
	}
	if err := c.do(ctx, http.MethodGet, "/apis/external-secrets.io/v1/externalsecrets", "", nil, &list); err != nil {
		return err
	}
	type target struct {
		es        externalSecret
		secretKey string
	}
	var targets []target
	for _, es := range list.Items {
		if ok, direct := es.reads(storeKey, key); ok {
			targets = append(targets, target{es, direct})
		}
	}
	if len(targets) == 0 {
		return fmt.Errorf("no ExternalSecret reads %s", e.Path)
	}
	start := c.now()
	for _, t := range targets {
		patch := map[string]any{"metadata": map[string]any{"annotations": map[string]string{"force-sync": start.UTC().Format(time.RFC3339Nano)}}}
		if err := c.do(ctx, http.MethodPatch, t.es.path(), "application/merge-patch+json", patch, nil); err != nil {
			return err
		}
	}
	for _, t := range targets {
		err := c.wait(ctx, "ExternalSecret "+t.es.Metadata.Namespace+"/"+t.es.Metadata.Name, func() (bool, error) {
			var cur externalSecret
			if err := c.do(ctx, http.MethodGet, t.es.path(), "", nil, &cur); err != nil {
				return false, err
			}
			if !cur.refreshedSince(start) {
				return false, nil
			}
			if t.secretKey == "" {
				return true, nil
			}
			name := cur.Spec.Target.Name
			if name == "" {
				name = cur.Metadata.Name
			}
			data, err := c.Secret(ctx, cur.Metadata.Namespace, name)
			if err != nil {
				return false, err
			}
			return data[t.secretKey] == value, nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// --- database login roles -------------------------------------------------

func roleSecret(role string) string { return dbCluster + "-" + strings.ReplaceAll(role, "_", "-") }

// SetRolePassword implements rotation.Database: the role's password Secret
// gets the password, and the wait ends when the database operator applied
// that version of the Secret.
func (c *Client) SetRolePassword(ctx context.Context, role, password string) error {
	if err := c.putSecret(ctx, dbNamespace, roleSecret(role), "kubernetes.io/basic-auth", map[string]string{"username": role, "password": password}); err != nil {
		return err
	}
	// A role disabled by an earlier rotation logs in again with the new
	// password.
	if err := c.setRoleLogin(ctx, role, true); err != nil {
		return err
	}
	return c.waitRoleApplied(ctx, role)
}

// DisableRole implements rotation.Database: the Cluster's managed role
// becomes NOLOGIN with its password removed (login false, disablePassword
// true, no passwordSecret), never an empty password. The role's Secret is
// left alone; the role no longer reads it.
func (c *Client) DisableRole(ctx context.Context, role string) error {
	if err := c.setRoleLogin(ctx, role, false); err != nil {
		return err
	}
	return c.wait(ctx, "the database operator to disable "+role, func() (bool, error) {
		var cl struct {
			Status struct {
				ManagedRolesStatus struct {
					ByStatus map[string][]string `json:"byStatus"`
				} `json:"managedRolesStatus"`
			} `json:"status"`
		}
		if err := c.do(ctx, http.MethodGet, clusterPath, "", nil, &cl); err != nil {
			return false, err
		}
		by := cl.Status.ManagedRolesStatus.ByStatus
		return slices.Contains(by["reconciled"], role) && !slices.Contains(by["pending-reconciliation"], role), nil
	})
}

const clusterPath = "/apis/postgresql.cnpg.io/v1/namespaces/" + dbNamespace + "/clusters/" + dbCluster

// setRoleLogin sets one managed role of the Cluster enabled (login with its
// password Secret) or disabled (NOLOGIN, password removed), keeping its other
// fields and the other roles. Nothing is written when the role is already in
// that state.
func (c *Client) setRoleLogin(ctx context.Context, role string, login bool) error {
	var cl struct {
		Spec struct {
			Managed struct {
				Roles []map[string]any `json:"roles"`
			} `json:"managed"`
		} `json:"spec"`
	}
	if err := c.do(ctx, http.MethodGet, clusterPath, "", nil, &cl); err != nil {
		return err
	}
	roles := cl.Spec.Managed.Roles
	i := slices.IndexFunc(roles, func(r map[string]any) bool { return r["name"] == role })
	if i < 0 {
		return fmt.Errorf("the database cluster %s does not manage the role %s", dbCluster, role)
	}
	r := roles[i]
	before, _ := json.Marshal(r)
	r["login"] = login
	if login {
		delete(r, "disablePassword")
		r["passwordSecret"] = map[string]any{"name": roleSecret(role)}
	} else {
		r["disablePassword"] = true
		delete(r, "passwordSecret")
	}
	if after, _ := json.Marshal(r); string(after) == string(before) {
		return nil
	}
	patch := map[string]any{"spec": map[string]any{"managed": map[string]any{"roles": roles}}}
	return c.do(ctx, http.MethodPatch, clusterPath, "application/merge-patch+json", patch, nil)
}

func (c *Client) waitRoleApplied(ctx context.Context, role string) error {
	return c.wait(ctx, "the database operator to apply the password of "+role, func() (bool, error) {
		s, err := c.secret(ctx, dbNamespace, roleSecret(role))
		if err != nil || s == nil {
			return false, err
		}
		var cl struct {
			Status struct {
				ManagedRolesStatus struct {
					PasswordStatus map[string]struct {
						ResourceVersion string `json:"resourceVersion"`
					} `json:"passwordStatus"`
				} `json:"managedRolesStatus"`
			} `json:"status"`
		}
		if err := c.do(ctx, http.MethodGet, clusterPath, "", nil, &cl); err != nil {
			return false, err
		}
		rv, _ := s.Metadata["resourceVersion"].(string)
		return rv != "" && cl.Status.ManagedRolesStatus.PasswordStatus[role].ResourceVersion == rv, nil
	})
}
