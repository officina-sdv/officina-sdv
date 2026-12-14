// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package stages_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	autoscalingv1 "k8s.io/api/autoscaling/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/officina-sdv/officina-sdv/bootloader/internal/openbao"
	"github.com/officina-sdv/officina-sdv/bootloader/internal/stages"
)

const resumeRunID = "01JBQ9RESUME0000000000000R"

// stubBao answers sys/init with a fixed state and refuses every other call,
// recording each request; a resume that reaches a refused call stops there.
type stubBao struct {
	mu          sync.Mutex
	initialised bool
	calls       []string
}

func (b *stubBao) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	b.calls = append(b.calls, r.Method+" "+strings.TrimPrefix(r.URL.Path, "/v1/"))
	init := b.initialised
	b.mu.Unlock()
	if r.Method == http.MethodGet && r.URL.Path == "/v1/sys/init" {
		_ = json.NewEncoder(w).Encode(map[string]bool{"initialized": init}) //nolint:misspell // OpenBao's field name
		return
	}
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write([]byte(`{"errors": ["stopped by the test"]}`))
}

// isInit reports an init request (OpenBao takes PUT or POST).
func isInit(call string) bool { return call == "PUT sys/init" || call == "POST sys/init" }

func (b *stubBao) seen() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.calls...)
}

// typedShares answers the share prompt with fixed lines and records the set
// asked for.
type promptShares struct {
	lines []string
	asked []openbao.ShareSet
}

func (s *promptShares) ReadShares(_ context.Context, set openbao.ShareSet, n int) ([]string, error) {
	s.asked = append(s.asked, set)
	return s.lines[:n], nil
}

type resumeEnv struct {
	kube   *fake.Clientset
	bao    *stubBao
	state  string
	audits []string
	log    bytes.Buffer
	term   bytes.Buffer
	r      *stages.OpenBaoResume
}

// newResume prepares a lab whose first-install hand-over state is given
// (empty: none) and whose OpenBao reports initialised or not.
func newResume(t *testing.T, initialised bool, handover map[string]string, objs ...runtime.Object) *resumeEnv {
	t.Helper()
	objs = append(objs,
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: stages.OpenBaoNamespace, Name: "openbao-0"}, Status: corev1.PodStatus{Phase: corev1.PodRunning}},
	)
	if handover != nil {
		objs = append(objs, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: openbao.SystemNamespace, Name: openbao.HandoverConfigMap}, Data: handover})
	}
	e := &resumeEnv{kube: fake.NewClientset(objs...), bao: &stubBao{initialised: initialised}, state: t.TempDir()}
	e.kube.PrependReactor("update", "statefulsets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetSubresource() != "scale" {
			return false, nil, nil
		}
		return true, a.(k8stesting.UpdateAction).GetObject().(*autoscalingv1.Scale), nil
	})
	srv := httptest.NewServer(e.bao)
	t.Cleanup(srv.Close)
	e.r = &stages.OpenBaoResume{
		Kube:     e.kube,
		Client:   func(context.Context) (*openbao.Client, error) { return openbao.NewClient(srv.URL, srv.Client()), nil },
		StateDir: e.state,
		RunID:    resumeRunID,
		Terminal: &e.term,
		Log:      &e.log,
		Poller:   stages.Poller{Timeout: time.Second, Interval: time.Millisecond},
		Audit:    func(action string) { e.audits = append(e.audits, action) },
	}
	return e
}

func (e *resumeEnv) handoverFiles(t *testing.T) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(e.state, "handover", "*"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (e *resumeEnv) kubeVerbs(resource string) []string {
	var out []string
	for _, a := range e.kube.Actions() {
		if a.GetResource().Resource == resource && a.GetVerb() != "get" && a.GetVerb() != "list" && a.GetVerb() != "watch" {
			v := a.GetVerb()
			if s := a.GetSubresource(); s != "" {
				v += "/" + s
			}
			out = append(out, v)
		}
	}
	return out
}

// A configured OpenBao is left as it is: no init, no hand-over, the
// published signing key is returned.
func TestResumeOpenBaoAlreadyConfigured(t *testing.T) {
	e := newResume(t, true, map[string]string{"state": openbao.StateConfigured},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: openbao.SystemNamespace, Name: openbao.SigningKeyConfigMap},
			Data: map[string]string{openbao.SigningKeyField: "PUBLIC KEY"}})
	res, err := e.r.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.PublicKeyPEM != "PUBLIC KEY" || res.HandoverPath != "" || res.Reinitialised || res.RootGenerated {
		t.Errorf("result %+v", res)
	}
	if got := e.bao.seen(); !slices.Equal(got, []string{"GET sys/init"}) {
		t.Errorf("OpenBao calls %v, want the init status only", got)
	}
	if f := e.handoverFiles(t); len(f) != 0 {
		t.Errorf("hand-over files written: %v", f)
	}
	if len(e.audits) != 0 {
		t.Errorf("audit events %v", e.audits)
	}
}

// A run killed between init and the hand-over file leaves OpenBao
// initialised in state initialising: the next run deletes its Raft storage,
// records the re-initialisation and initialises again.
func TestResumeOpenBaoInterruptedBeforeTheHandover(t *testing.T) {
	e := newResume(t, true, map[string]string{"state": openbao.StateInitialising, "handoverRunId": "01JBQ9EARLIER000000000000R"})
	_, err := e.r.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "stopped by the test") {
		t.Fatalf("err %v, want the stop at the new init", err)
	}
	if !slices.Equal(e.audits, []string{openbao.AuditReinit}) {
		t.Errorf("audit events %v, want %s", e.audits, openbao.AuditReinit)
	}
	if got := e.kubeVerbs("statefulsets"); !slices.Equal(got, []string{"update/scale", "update/scale"}) {
		t.Errorf("StatefulSet writes %v, want scale to zero and back", got)
	}
	if got := e.kubeVerbs("persistentvolumeclaims"); len(got) != 3 {
		t.Errorf("data claims deleted %v, want 3", got)
	}
	calls := e.bao.seen()
	if len(calls) < 2 || !isInit(calls[len(calls)-1]) {
		t.Errorf("OpenBao calls %v, want a new init after the reset", calls)
	}
	cm, err := e.kube.CoreV1().ConfigMaps(openbao.SystemNamespace).Get(context.Background(), openbao.HandoverConfigMap, metav1.GetOptions{})
	if err != nil || cm.Data["handoverRunId"] != resumeRunID || cm.Data["state"] != openbao.StateInitialising {
		t.Errorf("hand-over state %v, err %v; want initialising by this run", cm.Data, err)
	}
}

// A run killed after the hand-over file was written and before the root
// token was revoked: with the file gone the next run asks for recovery
// shares, never for unseal-key shares, and never writes a second hand-over.
func TestResumeOpenBaoAfterTheHandoverAsksForRecoveryShares(t *testing.T) {
	e := newResume(t, true, map[string]string{"state": openbao.StateHandedOver, "handoverRunId": "01JBQ9EARLIER000000000000R", "handoverSha256": strings.Repeat("a", 64)})
	shares := &promptShares{lines: []string{"recovery:1:AAAA", "recovery:2:BBBB", "recovery:3:CCCC"}}
	e.r.Shares = shares
	_, err := e.r.Run(context.Background())
	if err == nil {
		t.Fatal("the stub OpenBao refuses generate-root; want an error")
	}
	if !slices.Equal(shares.asked, []openbao.ShareSet{openbao.RecoverySet}) {
		t.Errorf("share sets asked %v, want the recovery shares once", shares.asked)
	}
	if !strings.Contains(e.log.String(), "recovery shares") {
		t.Errorf("log does not name the recovery shares:\n%s", e.log.String())
	}
	for _, c := range e.bao.seen() {
		if isInit(c) {
			t.Error("OpenBao initialised again although the hand-over was written")
		}
	}
	if f := e.handoverFiles(t); len(f) != 0 {
		t.Errorf("hand-over files written: %v", f)
	}
	if len(e.audits) != 0 {
		t.Errorf("audit events %v", e.audits)
	}
}

// An unseal-key share typed at the recovery prompt is refused with a message
// naming its set, before any call that uses it.
func TestResumeOpenBaoRefusesAnUnsealKeyShare(t *testing.T) {
	e := newResume(t, true, map[string]string{"state": openbao.StateHandedOver, "handoverRunId": "01JBQ9EARLIER000000000000R"})
	e.r.Shares = &promptShares{lines: []string{"unseal-key:1:AAAA", "recovery:2:BBBB", "recovery:3:CCCC"}}
	_, err := e.r.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "unseal-key shares") || !strings.Contains(err.Error(), "recovery shares are asked for") {
		t.Fatalf("err %v, want the refusal naming both sets", err)
	}
	for _, c := range e.bao.seen() {
		if strings.HasPrefix(c, "PUT sys/generate-root") || strings.HasPrefix(c, "POST sys/generate-root") {
			t.Errorf("share used although refused: %s", c)
		}
	}
}

// Without a terminal and without the hand-over file, the resume stops with a
// message instead of guessing; nothing is reset or initialised.
func TestResumeOpenBaoWithoutSharesStops(t *testing.T) {
	e := newResume(t, true, map[string]string{"state": openbao.StateHandedOver, "handoverRunId": "01JBQ9EARLIER000000000000R"})
	_, err := e.r.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "recovery shares") {
		t.Fatalf("err %v", err)
	}
	if got := e.kubeVerbs("statefulsets"); len(got) != 0 {
		t.Errorf("storage touched: %v", got)
	}
}

// The resume waits for the first OpenBao pod before it talks to OpenBao.
func TestResumeOpenBaoWaitsForItsPod(t *testing.T) {
	e := newResume(t, false, nil)
	pod, _ := e.kube.CoreV1().Pods(stages.OpenBaoNamespace).Get(context.Background(), "openbao-0", metav1.GetOptions{})
	pod.Status.Phase = corev1.PodPending
	if _, err := e.kube.CoreV1().Pods(stages.OpenBaoNamespace).UpdateStatus(context.Background(), pod, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	_, err := e.r.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "openbao/openbao-0") {
		t.Fatalf("err %v, want the pod wait to time out", err)
	}
	if got := e.bao.seen(); len(got) != 0 {
		t.Errorf("OpenBao called before its pod runs: %v", got)
	}
}

// The resume entry point needs its inputs.
func TestResumeOpenBaoNeedsItsInputs(t *testing.T) {
	r := &stages.OpenBaoResume{}
	if _, err := r.Run(context.Background()); err == nil {
		t.Fatal("empty resume accepted")
	}
}

// A re-run of stage 3 after a kill applies no OpenTofu phase twice: phases
// that the killed run applied plan no change and are not applied again, and
// the steps before the kill run their own checks again.
func TestStage3ResumeAfterAKill(t *testing.T) {
	plans := map[string][]byte{"system": tofuPlanJSON(t, "kubernetes_service_account_v1.officina_bootloader=create")}
	s, events, tofu, _ := newStage3(t, plans)
	killed := errors.New("deployer killed")
	s.Steps.Promote = func(context.Context) error { return killed }
	reg, _ := stages.NewRegistry(nopStage{1}, nopStage{2}, s)
	if _, err := reg.Run(context.Background(), stage3Plan("kubernetes_service_account_v1.officina_bootloader")); !errors.Is(err, killed) {
		t.Fatalf("first run: %v", err)
	}
	if !slices.Equal(tofu.applied, []string{"system"}) {
		t.Fatalf("first run applied %v", tofu.applied)
	}

	// The second run: the system phase now plans nothing.
	delete(plans, "system")
	tofu.applied = nil
	*events = nil
	s.Steps.Promote = step(events, "promote", nil)
	var nir *stages.NotInReleaseError
	if _, err := reg.Run(context.Background(), stage3Plan()); !errors.As(err, &nir) {
		t.Fatalf("second run: %v", err)
	}
	if len(tofu.applied) != 0 {
		t.Errorf("second run applied %v", tofu.applied)
	}
	if !slices.Contains(*events, "openbao") || !slices.Contains(*events, "promote") {
		t.Errorf("second run steps %v", *events)
	}
}
