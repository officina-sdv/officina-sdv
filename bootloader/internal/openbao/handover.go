// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package openbao

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Hand-over state, in ConfigMap officina-system/first-install-handover. It
// never holds share material.
const (
	HandoverConfigMap  = "first-install-handover"
	StateInitialising  = "initialising"
	StateHandedOver    = "handed-over"
	StateConfigured    = "configured"
	handoverDir        = "handover"
	firstAdminPath     = "officina/handover/first-admin"
	firstAdminLinePref = "First administrator one-time password: "
)

// HandoverPath returns the hand-over file of a run on the state volume.
func HandoverPath(stateDir, runID string) string {
	return filepath.Join(stateDir, handoverDir, "recovery-shares-"+runID+".txt")
}

type handoverState struct {
	State, RunID, SHA256 string
}

func readHandoverState(ctx context.Context, kube kubernetes.Interface) (handoverState, error) {
	cm, err := kube.CoreV1().ConfigMaps(SystemNamespace).Get(ctx, HandoverConfigMap, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return handoverState{}, nil
	}
	if err != nil {
		return handoverState{}, fmt.Errorf("read ConfigMap %s/%s: %w", SystemNamespace, HandoverConfigMap, err)
	}
	return handoverState{State: cm.Data["state"], RunID: cm.Data["handoverRunId"], SHA256: cm.Data["handoverSha256"]}, nil
}

func writeHandoverState(ctx context.Context, kube kubernetes.Interface, st handoverState) error {
	data := map[string]string{"state": st.State}
	if st.RunID != "" {
		data["handoverRunId"] = st.RunID
	}
	if st.SHA256 != "" {
		data["handoverSha256"] = st.SHA256
	}
	cms := kube.CoreV1().ConfigMaps(SystemNamespace)
	cm, err := cms.Get(ctx, HandoverConfigMap, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		_, err = cms.Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: HandoverConfigMap, Namespace: SystemNamespace},
			Data:       data,
		}, metav1.CreateOptions{})
		return err
	}
	if err != nil {
		return err
	}
	cm.Data = data
	_, err = cms.Update(ctx, cm, metav1.UpdateOptions{})
	return err
}

// handoverRunID returns the run named by a hand-over file's name.
func handoverRunID(path string) string {
	return strings.TrimSuffix(strings.TrimPrefix(filepath.Base(path), "recovery-shares-"), ".txt")
}

// appendRecoveryShares appends the recovery shares to the hand-over file
// that holds the unseal-key shares (a new file of the run when none is
// left), fsyncs it, and returns its path and the SHA-256 of the whole file.
func appendRecoveryShares(stateDir, runID string, recovery []Share) (string, string, error) {
	path, _, err := FindUnsealShares(stateDir)
	if err != nil {
		return "", "", err
	}
	text := recoveryText(recovery)
	if path != "" {
		err = writeSynced(path, []byte(text), true)
	} else {
		path = HandoverPath(stateDir, runID)
		text = fmt.Sprintf("Officina SDV first-install hand-over, run %s\n", runID) + text
		err = writeSynced(path, []byte(text), false)
	}
	if err != nil {
		return "", "", err
	}
	data, err := os.ReadFile(path) //nolint:gosec // hand-over file on the state volume
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(data)
	return path, hex.EncodeToString(sum[:]), nil
}

// writeSynced writes or appends to a file with mode 0600 and fsyncs it and
// its directory.
func writeSynced(path string, data []byte, appendTo bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if appendTo {
		flags = os.O_WRONLY | os.O_APPEND
	}
	f, err := os.OpenFile(path, flags, 0o600) //nolint:gosec // path below the deployer's state directory
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	d, err := os.Open(dir) //nolint:gosec // the state directory
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// handoverFiles returns the hand-over files on the state volume, oldest
// name first.
func handoverFiles(stateDir string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(stateDir, handoverDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "recovery-shares-") {
			out = append(out, filepath.Join(stateDir, handoverDir, e.Name()))
		}
	}
	sort.Strings(out)
	return out, nil
}

// HandOverFirstAdmin hands over the first administrator's one-time password:
// it reads kv/officina/handover/first-admin, appends it to the hand-over file
// (or writes a new one for runID when none is left), shows it once and then
// destroys every version of the entry. A run interrupted before the destroy
// leaves the line in the file, and the next run only destroys the entry. An
// absent entry changes nothing. Errors never show the password.
func HandOverFirstAdmin(ctx context.Context, c *Client, stateDir, runID string, term io.Writer) error {
	e, err := c.ReadKV(ctx, firstAdminPath)
	if IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	pw, _ := e.Data["password"].(string)
	if pw == "" {
		return fmt.Errorf("kv/%s holds no password", firstAdminPath)
	}
	line := []byte(firstAdminLinePref + pw + "\n")
	files, err := handoverFiles(stateDir)
	if err != nil {
		return err
	}
	written := false
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // hand-over file on the state volume
		if err != nil {
			return err
		}
		if bytes.Contains(b, line) {
			written = true
		}
	}
	if !written {
		if len(files) > 0 {
			err = writeSynced(files[len(files)-1], append([]byte("\n"), line...), true)
		} else {
			err = writeSynced(HandoverPath(stateDir, runID), line, false)
		}
		if err != nil {
			// File errors name the path, never the data.
			return fmt.Errorf("write the first administrator's password to the hand-over file: %w", err)
		}
		if term != nil {
			fmt.Fprintf(term, "\n%s", line)
		}
	}
	if err := c.DestroyKV(ctx, firstAdminPath); err != nil {
		return fmt.Errorf("destroy kv/%s: %w", firstAdminPath, err)
	}
	return nil
}
