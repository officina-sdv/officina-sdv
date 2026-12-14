// SPDX-FileCopyrightText: 2026 The Officina SDV Authors
// SPDX-License-Identifier: Apache-2.0

package charts_test

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const (
	// collectorService is the audit collector's Service inside the cluster.
	collectorService = "audit-collector.officina-audit-collector.svc"
	// stage3 is the deployer stage that installs the secret store.
	stage3 = "../../../../bootloader/tofu/stage3-foundation/"
)

func readYAML(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := yaml.Unmarshal(data, &out); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return out
}

func readText(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// httpAuditURI returns the target of the secret store's http audit device,
// from the server configuration the deployer installs.
func httpAuditURI(t *testing.T) *url.URL {
	t.Helper()
	config, _ := dig(readYAML(t, stage3+"values/openbao.yaml"), "server", "ha", "raft", "config").(string)
	m := regexp.MustCompile(`(?s)audit\s+"http"\s+"[^"]*"\s*\{.*?\buri\s*=\s*"([^"]+)"`).FindStringSubmatch(config)
	if m == nil {
		t.Fatal("the secret store's configuration declares no http audit device with a uri")
	}
	u, err := url.Parse(m[1])
	if err != nil || u.Port() == "" {
		t.Fatalf("http audit device uri %q: no port (%v)", m[1], err)
	}
	return u
}

// sidecarForwardTarget returns the host and port the secret store's audit
// sidecar forwards the file audit device to.
func sidecarForwardTarget(t *testing.T) (host, port string) {
	t.Helper()
	sidecar := readYAML(t, "../../../../charts/platform/audit/openbao-sidecar-values.yaml")
	for _, c := range anyList(dig(sidecar, "server", "extraContainers")) {
		for _, a := range strs(anyMap(c)["args"]) {
			if v, ok := strings.CutPrefix(a, "--prop=host="); ok {
				host = v
			}
			if v, ok := strings.CutPrefix(a, "--prop=port="); ok {
				port = v
			}
		}
	}
	if host == "" || port == "" {
		t.Fatalf("the audit sidecar names no forward target (host %q, port %q)", host, port)
	}
	return host, port
}

// stage3EgressPorts returns the ports a rule of the secret store's
// namespace opens in the deployer's stage 3, with every reference to the
// collector's declared ports resolved, and the ports the rule writes as
// numbers of its own.
func stage3EgressPorts(t *testing.T, rule string, declared map[string]any) (ports, literals []string) {
	t.Helper()
	tf := readText(t, stage3+"openbao.tf")
	loc := regexp.MustCompile(`name\s*=\s*"` + regexp.QuoteMeta(rule) + `"`).FindStringIndex(tf)
	if loc == nil {
		t.Fatalf("stage 3 has no rule %s for the secret store's namespace", rule)
	}
	var block []string
	for _, line := range strings.Split(tf[loc[1]:], "\n")[1:] {
		if strings.HasPrefix(strings.TrimSpace(line), "}") {
			break
		}
		block = append(block, line)
	}
	for _, m := range regexp.MustCompile(`\bport\s*=\s*([^\s},]+)`).FindAllStringSubmatch(strings.Join(block, "\n"), -1) {
		token := m[1]
		if key, ok := strings.CutPrefix(token, "local.audit_ports."); ok {
			if declared[key] == nil {
				t.Errorf("rule %s opens %s, which the collector does not declare", rule, token)
				continue
			}
			ports = append(ports, fmt.Sprint(declared[key]))
			continue
		}
		ports = append(ports, token)
		literals = append(literals, token)
	}
	if len(literals) == 0 && !regexp.MustCompile(`audit_ports\s*=\s*yamldecode\(file\("\$\{var\.platform_charts\}/platform/audit/values\.yaml"\)\)\.ports`).MatchString(tf) {
		t.Errorf("stage 3 does not read local.audit_ports from the ports the audit chart declares")
	}
	sort.Strings(ports)
	return ports, literals
}

// fluentBitSections returns the sections of one kind ("INPUT") of a Fluent
// Bit configuration, each as its keys in lower case with their values.
func fluentBitSections(config, kind string) []map[string]string {
	var out []map[string]string
	var cur map[string]string
	for _, line := range strings.Split(config, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "["):
			cur = nil
			if line == "["+kind+"]" {
				cur = map[string]string{}
				out = append(out, cur)
			}
		case cur != nil && line != "" && !strings.HasPrefix(line, "#"):
			key, value, _ := strings.Cut(line, " ")
			cur[strings.ToLower(key)] = strings.TrimSpace(value)
		}
	}
	return out
}

// The secret store writes its audit trail to the collector twice: its http
// audit device posts each record, and the sidecar of every replica forwards
// the file audit device. Both namespaces deny what no policy allows, and a
// connection that a policy drops does not fail at once: the secret store
// holds every request until the http device gives up.
//
// The collector's chart declares the two ports once. This test ties to that
// declaration everything that must agree with it and lives in another tool:
// the port in the http device's address and the sidecar's forward port, the
// secret store's egress rule in the deployer's stage 3 (which reads the
// declaration and writes no number of its own), the collector's ingress
// policy, and the collector's inputs, container ports and Service ports.
func TestSecretStoreAuditDevicesReachTheCollector(t *testing.T) {
	declared := anyMap(readYAML(t, "../../../../charts/platform/audit/values.yaml")["ports"])
	uri := httpAuditURI(t)
	forwardHost, forwardPort := sidecarForwardTarget(t)

	if uri.Hostname() != collectorService || forwardHost != collectorService {
		t.Errorf("the audit devices send to %q and %q, want the Service %s", uri.Hostname(), forwardHost, collectorService)
	}
	if got := fmt.Sprint(declared["secretStore"]); got != uri.Port() {
		t.Errorf("the http audit device posts to port %s, but the collector declares port %s for it", uri.Port(), got)
	}
	if got := fmt.Sprint(declared["forward"]); got != forwardPort {
		t.Errorf("the audit sidecar forwards to port %s, but the collector declares port %s for it", forwardPort, got)
	}
	want := []string{uri.Port(), forwardPort}
	sort.Strings(want)

	// The secret store's side: its namespace's egress rule.
	egress, literals := stage3EgressPorts(t, "allow-audit-collector", declared)
	if !slices.Equal(egress, want) {
		t.Errorf("the secret store's egress rule allow-audit-collector opens ports %v, but its audit devices use %v", egress, want)
	}
	if len(literals) > 0 {
		t.Errorf("the secret store's egress rule allow-audit-collector repeats the ports %v as numbers; it must read them from the collector's declaration (local.audit_ports)", literals)
	}

	// The collector's side.
	docs := renderApplications(t, nil)["audit"]
	var policy map[string]any
	for _, d := range docsOfKind(docs, "NetworkPolicy") {
		if dig(d, "metadata", "namespace") == "officina-audit-collector" && dig(d, "metadata", "name") == "allow-secret-store-audit" {
			policy = d
		}
	}
	if policy == nil {
		t.Fatal("the audit Application renders no NetworkPolicy officina-audit-collector/allow-secret-store-audit")
	}
	if from := fmt.Sprint(dig(policy, "spec", "ingress")); !strings.Contains(from, "kubernetes.io/metadata.name:openbao") {
		t.Errorf("the collector's policy allow-secret-store-audit does not admit the secret store's namespace: %s", from)
	}
	ingress := policyPorts(policy)
	sort.Strings(ingress)
	if !slices.Equal(ingress, want) {
		t.Errorf("the collector's policy allow-secret-store-audit opens ports %v, but the audit devices use %v", ingress, want)
	}

	var config string
	for _, d := range docsOfKind(docs, "ConfigMap") {
		if c, ok := dig(d, "data", "fluent-bit.conf").(string); ok {
			config += c
		}
	}
	listeners := map[string]map[string]string{}
	for _, in := range fluentBitSections(config, "INPUT") {
		if in["port"] != "" {
			listeners[in["port"]] = in
		}
	}
	if in := listeners[uri.Port()]; in == nil || in["name"] != "http" || (uri.Scheme == "https") != strings.EqualFold(in["tls"], "on") {
		t.Errorf("the collector's input on port %s is %v, want an http input with TLS as %s asks", uri.Port(), in, uri.Scheme)
	}
	if in := listeners[forwardPort]; in == nil || in["name"] != "forward" {
		t.Errorf("the collector's input on port %s is %v, want a forward input", forwardPort, in)
	}

	deployment := named(docs, "Deployment", "audit-collector")
	var containerPorts []string
	for _, c := range anyList(dig(deployment, "spec", "template", "spec", "containers")) {
		for _, p := range anyList(anyMap(c)["ports"]) {
			containerPorts = append(containerPorts, fmt.Sprint(anyMap(p)["containerPort"]))
		}
	}
	var servicePorts []string
	for _, p := range anyList(dig(named(docs, "Service", "audit-collector"), "spec", "ports")) {
		servicePorts = append(servicePorts, fmt.Sprint(anyMap(p)["port"]))
	}
	for _, port := range want {
		if !slices.Contains(containerPorts, port) {
			t.Errorf("the collector's container exposes ports %v, not %s", containerPorts, port)
		}
		if !slices.Contains(servicePorts, port) {
			t.Errorf("the Service audit-collector exposes ports %v, not %s", servicePorts, port)
		}
	}

	// The same address wherever else it is written: the deployer and the
	// handshake compare the declared http device with it.
	var mentions []string
	stringsIn(readYAML(t, "../../../../charts/platform/handshake/values.yaml"), &mentions)
	for _, m := range regexp.MustCompile(`"(https://audit-collector\.[^"]*)"`).FindAllStringSubmatch(readText(t, "../../../../bootloader/internal/openbao/init.go"), -1) {
		mentions = append(mentions, m[1])
	}
	found := 0
	for _, s := range mentions {
		if strings.HasPrefix(s, "https://audit-collector.") {
			found++
			if s != uri.String() {
				t.Errorf("the http audit device's address is written as %s and as %s", uri, s)
			}
		}
	}
	if found < 2 {
		t.Errorf("found the http audit device's address %d times outside the server configuration, want the deployer's and the handshake's", found)
	}
}

// The http audit device verifies the collector's certificate with the roots
// the OpenBao process trusts: it has no certificate authority setting of
// its own. The collector's certificate comes from the lab's certificate
// authority, which no image ships, so the deployer gives it to the secret
// store's pods: a ConfigMap with the lab CA certificate in the secret
// store's namespace, mounted in the server container, in a directory that
// SSL_CERT_DIR adds to the roots of the image. SSL_CERT_FILE stays unset;
// it would replace the image's roots.
func TestSecretStoreTrustsTheCollectorCertificate(t *testing.T) {
	uri := httpAuditURI(t)
	if uri.Scheme != "https" {
		t.Fatalf("the http audit device posts to %s, want https", uri)
	}

	// The certificate the collector presents: for the name the device
	// dials, from the lab's certificate authority.
	docs := renderApplications(t, nil)["audit"]
	cert := named(docs, "Certificate", "audit-collector")
	if cert == nil {
		t.Fatal("the audit Application renders no Certificate audit-collector")
	}
	if !slices.Contains(strs(dig(cert, "spec", "dnsNames")), uri.Hostname()) {
		t.Errorf("the collector's certificate names %v, not %s", dig(cert, "spec", "dnsNames"), uri.Hostname())
	}
	if dig(cert, "spec", "issuerRef", "kind") != "ClusterIssuer" || dig(cert, "spec", "issuerRef", "name") != "officina-lab-ca" {
		t.Errorf("the collector's certificate comes from %v, want the ClusterIssuer officina-lab-ca", dig(cert, "spec", "issuerRef"))
	}

	// The trust of the secret store's pods.
	server := anyMap(readYAML(t, stage3+"values/openbao.yaml")["server"])
	env := anyMap(server["extraEnvironmentVars"])
	dir, _ := env["SSL_CERT_DIR"].(string)
	if dir == "" {
		t.Fatalf("the http audit device posts to %s, but the secret store's pods trust no certificate authority for it: server.extraEnvironmentVars.SSL_CERT_DIR is not set", uri)
	}
	if env["SSL_CERT_FILE"] != nil {
		t.Errorf("SSL_CERT_FILE is set to %v: it replaces the roots of the image", env["SSL_CERT_FILE"])
	}
	volume := ""
	for _, m := range anyList(server["volumeMounts"]) {
		if anyMap(m)["mountPath"] == dir {
			volume, _ = anyMap(m)["name"].(string)
			if anyMap(m)["readOnly"] != true {
				t.Errorf("the mount of %s is not read-only", dir)
			}
		}
	}
	configMap := ""
	for _, v := range anyList(server["volumes"]) {
		if volume != "" && anyMap(v)["name"] == volume {
			configMap, _ = dig(anyMap(v), "configMap", "name").(string)
			// Every key of the ConfigMap is a file of the directory: a
			// selection of keys would have to name the certificate's.
			if items := dig(anyMap(v), "configMap", "items"); items != nil {
				t.Errorf("the volume %s selects keys of ConfigMap %s (%v); the certificate's key must be one of the files", volume, configMap, items)
			}
		}
	}
	if configMap == "" {
		t.Fatalf("SSL_CERT_DIR is %s, but no ConfigMap volume is mounted there (mount %q)", dir, volume)
	}

	// The deployer installs that ConfigMap, with the lab CA certificate,
	// as an object of the OpenBao release itself, so that it exists when
	// the release's pods mount it. The locked chart renders the objects of
	// its top-level value extraObjects and no other: the same list below
	// another key (server, for one) is ignored without an error.
	values := openBaoReleaseValues(t)
	const object = "extraObjects/#/"
	for path := range values {
		if i := strings.Index(path, object); i > 0 {
			t.Errorf("the OpenBao release sets %s: the chart reads extraObjects only at the top level of its values", path)
		}
	}
	if len(values) == 0 || values[object+"kind"] == "" {
		t.Fatalf("the OpenBao release installs no extra object at the top level of its values: ConfigMap %s does not exist when its pods mount it", configMap)
	}
	for field, want := range map[string]string{
		"apiVersion":         `"v1"`,
		"kind":               `"ConfigMap"`,
		"metadata/name":      `"` + configMap + `"`,
		"metadata/namespace": "module.openbao_namespace.name",
	} {
		if got := values[object+field]; got != want {
			t.Errorf("the extra object of the OpenBao release has %s = %s, want %s", field, got, want)
		}
	}
	// One file, ca.crt, whose content is the lab CA certificate the
	// deployer passes; nothing else is a trusted root.
	var keys []string
	for path := range values {
		if key, ok := strings.CutPrefix(path, object+"data/"); ok {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	if !slices.Equal(keys, []string{"ca.crt"}) {
		t.Errorf("ConfigMap %s holds the keys %v, want only ca.crt", configMap, keys)
	}
	if got := values[object+"data/ca.crt"]; got != "var.lab_ca_certificate" {
		t.Errorf("ConfigMap %s holds %s as ca.crt, want var.lab_ca_certificate", configMap, got)
	}

	// The certificate is not empty: stage 3 refuses a lab CA certificate
	// that holds no certificate, instead of mounting an empty file that
	// trusts nothing.
	variable := regexp.MustCompile(`(?s)variable\s+"lab_ca_certificate"\s*\{(.*?)\n\}`).FindStringSubmatch(readText(t, stage3+"variables.tf"))
	if variable == nil {
		t.Fatal("stage 3 has no variable lab_ca_certificate")
	}
	validation := regexp.MustCompile(`(?s)validation\s*\{(.*?)\n  \}`).FindStringSubmatch(variable[1])
	if validation == nil || !strings.Contains(validation[1], "var.lab_ca_certificate") || !strings.Contains(validation[1], "-----BEGIN CERTIFICATE-----") {
		t.Errorf("stage 3 accepts an empty lab CA certificate: the variable lab_ca_certificate has no validation that requires a certificate")
	}
	if regexp.MustCompile(`(?m)^\s*default\s*=`).MatchString(variable[1]) {
		t.Errorf("the variable lab_ca_certificate has a default: a run that passes no certificate must fail")
	}
}

// openBaoReleaseValues returns the values the deployer sets on the OpenBao
// release next to its values file: every assignment of the yamlencode
// argument of helm_release.openbao, by its path. A list element is "#".
func openBaoReleaseValues(t *testing.T) map[string]string {
	t.Helper()
	release := regexp.MustCompile(`(?s)resource\s+"helm_release"\s+"openbao"\s*\{(.*?)\n\}`).FindStringSubmatch(readText(t, stage3+"openbao.tf"))
	if release == nil {
		t.Fatal("stage 3 has no OpenBao release")
	}
	_, body, ok := strings.Cut(release[1], "yamlencode(")
	if !ok {
		t.Fatal("the OpenBao release sets no values of its own")
	}
	out, err := hclAssignments(body)
	if err != nil {
		t.Fatalf("the values of the OpenBao release: %v", err)
	}
	return out
}

// hclAssignments reads the object expression at the start of text and
// returns each assignment whose value is not an object or a list, by the
// path of its keys ("/"-separated; an element of a list is "#"). The value
// is the expression as written, up to the end of its line.
func hclAssignments(text string) (map[string]string, error) {
	out := map[string]string{}
	var stack []string
	pending := ""
	isIdent := func(c byte) bool {
		return c == '_' || c == '.' || c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	// assigns reports whether an "=" that is not a comparison or an arrow
	// follows position i, after blanks.
	assigns := func(i int) bool {
		for i < len(text) && (text[i] == ' ' || text[i] == '\t') {
			i++
		}
		return i+1 < len(text) && text[i] == '=' && text[i+1] != '=' && text[i+1] != '>'
	}
	// value records text[start:end] as the value of the pending key; with
	// end < 0 the value is an expression that runs to the end of its line.
	value := func(start, end int) {
		if pending == "" || len(stack) == 0 {
			return
		}
		v := ""
		if end >= 0 {
			v = text[start:end]
		} else {
			v, _, _ = strings.Cut(text[start:], "\n")
			v, _, _ = strings.Cut(v, " #")
			v = strings.TrimSpace(v)
			for strings.HasSuffix(v, ",") || strings.HasSuffix(v, "}") && strings.Count(v, "{") < strings.Count(v, "}") {
				v = strings.TrimSpace(v[:len(v)-1])
			}
		}
		// The outermost object has no key.
		out[strings.Join(append(slices.Clone(stack[1:]), pending), "/")] = v
		pending = ""
	}
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case c == '#' || c == '/' && i+1 < len(text) && text[i+1] == '/':
			for i < len(text) && text[i] != '\n' {
				i++
			}
		case c == '"':
			start := i
			for i++; i < len(text) && text[i] != '"'; i++ {
				if text[i] == '\\' {
					i++
				}
			}
			if i >= len(text) {
				return nil, fmt.Errorf("a string is not closed")
			}
			if assigns(i + 1) {
				pending = text[start+1 : i]
			} else {
				value(start, i+1)
			}
		case isIdent(c):
			start := i
			for i+1 < len(text) && isIdent(text[i+1]) {
				i++
			}
			if assigns(i + 1) {
				pending = text[start : i+1]
			} else {
				value(start, -1)
			}
		case c == '{' || c == '[':
			key := pending
			if key == "" {
				key = "#"
			}
			stack, pending = append(stack, key), ""
		case c == '}' || c == ']':
			if len(stack) == 0 {
				return nil, fmt.Errorf("a bracket closes nothing")
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return out, nil
			}
		}
	}
	return nil, fmt.Errorf("the object is not closed")
}

// The reader of the release's values, on its own: nesting, lists, strings
// that hold brackets, comments and a value on the line of its object.
func TestHCLAssignments(t *testing.T) {
	got, err := hclAssignments(`{
      server = {
        image = { tag = "${local.a.tag}@${local.a.digest}" } # {not a key = 1}
        list  = [for c in local.x : merge(c, { image = local.image["y"] })]
      }
      extraObjects = [
        {
          kind = "ConfigMap"
          data = { "ca.crt" = var.lab_ca_certificate }
        },
      ]
    }), "ignored = 1"`)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"server/image/tag":           `"${local.a.tag}@${local.a.digest}"`,
		"server/list/#/image":        `local.image["y"] })]`,
		"extraObjects/#/kind":        `"ConfigMap"`,
		"extraObjects/#/data/ca.crt": "var.lab_ca_certificate",
	}
	for path, value := range want {
		if got[path] != value {
			t.Errorf("%s = %q, want %q", path, got[path], value)
		}
	}
	if len(got) != len(want) {
		t.Errorf("read past the object or inside a comment: %v", got)
	}
}
