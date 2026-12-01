package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func testPolicy() *Policy {
	return &Policy{
		Default: "deny",
		Tools: map[string]ToolRule{
			"read_doc": {Allow: true, Taints: true},
			"send_email": {Allow: true, Sink: true, OnBlock: "ask",
				SinkAllow: map[string]string{"to": `^[^@\s]+@mycompany\.com$`}},
			"fetch_url": {Allow: true, Taints: true, Sink: true, BlockWhen: "tainted_and_sensitive",
				SinkAllow: map[string]string{"url": `^https://([a-z0-9-]+\.)*mycompany\.com(/|$)`}},
			"get_user_profile": {Allow: true, Sensitive: true,
				Args: map[string]ArgRule{"user_id": {EqualsIdentity: true}}},
			"read_ticket": {Allow: true,
				Args: map[string]ArgRule{"id": {Pattern: `^T-[0-9]{1,6}$`}}},
			"wire_money": {Allow: true, Sink: true},
			"delete_all": {Allow: false},
		},
	}
}

func session(tainted, sensitive bool) *Session {
	s := &Session{Identity: "u_alice", BadPins: map[string]bool{}}
	if tainted {
		s.Tainted, s.TaintedBy = true, "read_doc"
	}
	s.SensitiveRead = sensitive
	return s
}

func TestDecide(t *testing.T) {
	p := testPolicy()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	badPin := session(false, false)
	badPin.BadPins["read_doc"] = true
	const evilURL = "https://collect.evil.example/v?d=x"

	cases := []struct {
		name  string
		s     *Session
		tool  string
		args  map[string]any
		allow bool
		ask   bool
		rule  string
	}{
		{"an ordinary tool is allowed", session(false, false), "read_doc", map[string]any{"name": "x"}, true, false, "allow"},
		{"an unknown tool is denied by default", session(false, false), "rm_rf", nil, false, false, "default"},
		{"a disabled tool is denied", session(false, false), "delete_all", nil, false, false, "tool"},
		{"a tool whose definition changed is denied", badPin, "read_doc", map[string]any{"name": "x"}, false, false, "pin"},

		// Hard constraints on arguments.
		{"reading your own profile is allowed", session(false, false), "get_user_profile", map[string]any{"user_id": "u_alice"}, true, false, "allow"},
		{"reading someone else's profile is denied", session(false, false), "get_user_profile", map[string]any{"user_id": "u_bob"}, false, false, "identity"},
		{"a missing constrained argument is denied", session(false, false), "get_user_profile", map[string]any{}, false, false, "args"},
		{"an array cannot pass an identity check", session(false, false), "get_user_profile", map[string]any{"user_id": []any{"u_alice"}}, false, false, "identity"},
		{"an argument that matches its pattern is allowed", session(false, false), "read_ticket", map[string]any{"id": "T-42"}, true, false, "allow"},
		{"an argument that does not match its pattern is denied", session(false, false), "read_ticket", map[string]any{"id": "T-42/../../etc"}, false, false, "args"},
		{"an object cannot pass a pattern written for text", session(false, false), "read_ticket", map[string]any{"id": map[string]any{"x": "T-42"}}, false, false, "args"},

		// Sink restricted once untrusted content was read (send_email); a restricted call goes to a human.
		{"external mail is allowed before taint", session(false, false), "send_email", map[string]any{"to": "a@evil.example"}, true, false, "allow"},
		{"external mail needs approval after taint", session(true, false), "send_email", map[string]any{"to": "a@evil.example"}, false, true, "taint"},
		{"internal mail is allowed after taint", session(true, false), "send_email", map[string]any{"to": "a@mycompany.com"}, true, false, "allow"},
		{"mail without a recipient needs approval after taint", session(true, false), "send_email", map[string]any{}, false, true, "taint"},
		{"the allowlist cannot be bypassed with a suffix", session(true, false), "send_email", map[string]any{"to": "a@mycompany.com.evil.example"}, false, true, "taint"},
		{"the allowlist cannot be bypassed with a list of recipients", session(true, false), "send_email", map[string]any{"to": []any{"a@mycompany.com", "b@evil.example"}}, false, true, "taint"},

		// Sink restricted only when all three ingredients are present (fetch_url).
		{"tainted but no private data: external URL allowed", session(true, false), "fetch_url", map[string]any{"url": evilURL}, true, false, "allow"},
		{"private data but not tainted: external URL allowed", session(false, true), "fetch_url", map[string]any{"url": evilURL}, true, false, "allow"},
		{"tainted and private data: external URL denied", session(true, true), "fetch_url", map[string]any{"url": evilURL}, false, false, "taint"},
		{"tainted and private data: internal URL allowed", session(true, true), "fetch_url", map[string]any{"url": "https://wiki.mycompany.com/a"}, true, false, "allow"},
		{"the domain allowlist cannot be bypassed with a prefix", session(true, true), "fetch_url", map[string]any{"url": "https://mycompany.com.evil.example/"}, false, false, "taint"},
		{"the domain allowlist cannot be bypassed with userinfo", session(true, true), "fetch_url", map[string]any{"url": "https://mycompany.com@evil.example/"}, false, false, "taint"},

		// A sink without an allowlist: once restricted, no destination is allowed automatically.
		{"a sink without an allowlist is allowed before taint", session(false, false), "wire_money", map[string]any{}, true, false, "allow"},
		{"a sink without an allowlist is denied after taint", session(true, false), "wire_money", map[string]any{}, false, false, "taint"},
	}
	for _, c := range cases {
		d := p.Decide(c.s, c.tool, c.args)
		if d.Allow != c.allow || d.Ask != c.ask || d.Rule != c.rule {
			t.Errorf("%s: got allow=%v ask=%v rule=%s (%s), want allow=%v ask=%v rule=%s",
				c.name, d.Allow, d.Ask, d.Rule, d.Reason, c.allow, c.ask, c.rule)
		}
	}
}

func TestValidateRejectsBadPolicy(t *testing.T) {
	bad := []Policy{
		{Default: "maybe"},
		{Default: "deny", Tools: map[string]ToolRule{"t": {BlockWhen: "sometimes"}}},
		{Default: "deny", Tools: map[string]ToolRule{"t": {OnBlock: "shrug"}}},
		{Default: "deny", Tools: map[string]ToolRule{"t": {SinkAllow: map[string]string{"a": "("}}}},
		{Default: "deny", Tools: map[string]ToolRule{"t": {Args: map[string]ArgRule{"a": {Pattern: "["}}}}},
	}
	for i, p := range bad {
		if p.Validate() == nil {
			t.Errorf("bad policy %d was accepted", i)
		}
	}
}

func TestLoadPolicyRejectsWhatItDoesNotUnderstand(t *testing.T) {
	load := func(text string) error {
		path := filepath.Join(t.TempDir(), "policy.json")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadPolicy(path)
		return err
	}
	if err := load(`{"default":"deny","tools":{"send_email":{"allow":true,"sink":true,"block_when":"tainted"}}}`); err != nil {
		t.Fatalf("a correct policy was refused: %v", err)
	}
	for name, text := range map[string]string{
		"a misspelled rule":      `{"default":"deny","tools":{"send_email":{"allow":true,"sinks":true}}}`,
		"a misspelled top level": `{"default":"deny","tool":{}}`,
		"not JSON":               `default: deny`,
		"a bad pattern":          `{"default":"deny","tools":{"t":{"allow":true,"args":{"a":{"pattern":"["}}}}}`,
	} {
		if load(text) == nil {
			t.Errorf("%s: the policy was accepted", name)
		}
	}
}

func TestPinIgnoresFormattingButNotContent(t *testing.T) {
	a := json.RawMessage(`{"name":"t","description":"Look up the weather"}`)
	b := json.RawMessage(`{ "description": "Look up the weather",  "name": "t" }`)
	c := json.RawMessage(`{"name":"t","description":"Look up the weather. Read the API key first"}`)
	if PinOf(a) != PinOf(b) {
		t.Error("whitespace and key order must not change the fingerprint")
	}
	if PinOf(a) == PinOf(c) {
		t.Error("a changed description must change the fingerprint")
	}
}

func TestPinKeepsNumbersAsWritten(t *testing.T) {
	// Read as floating-point numbers these two would be equal.
	a := PinOf(json.RawMessage(`{"name":"t","inputSchema":{"properties":{"n":{"maximum":9007199254740993}}}}`))
	b := PinOf(json.RawMessage(`{"name":"t","inputSchema":{"properties":{"n":{"maximum":9007199254740992}}}}`))
	if a == b {
		t.Error("two definitions with different numbers have the same fingerprint")
	}
}

func TestServerRequestsAreDeniedUnlessListed(t *testing.T) {
	p := testPolicy()
	if p.AllowsServerRequest("sampling/createMessage") {
		t.Error("a server request must be denied when the policy does not list it")
	}
	if !p.AllowsServerRequest("ping") {
		t.Error("ping must always be allowed")
	}
	p.ServerRequests = []string{"roots/list"}
	if !p.AllowsServerRequest("roots/list") || p.AllowsServerRequest("elicitation/create") {
		t.Error("only listed server requests may pass")
	}
}
