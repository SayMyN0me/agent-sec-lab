package main

// policy.go: the policy engine.
//
// Input:  one tool call (tool name and arguments) and the state of the session.
// Output: allow, deny, or "ask a human", with the reason.
//
// Everything in this file is deterministic code. No model is involved, so the
// outcome does not depend on whether the model was fooled.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
)

// ArgRule is a hard constraint on one argument. It is checked on every call.
type ArgRule struct {
	Pattern        string `json:"pattern,omitempty"`         // the value must match this regular expression
	EqualsIdentity bool   `json:"equals_identity,omitempty"` // the value must equal the identity of the session's user
}

// ToolRule is the policy for one tool.
type ToolRule struct {
	Allow     bool               `json:"allow"`                // may the tool be called at all
	Taints    bool               `json:"taints,omitempty"`     // its output is untrusted: after a call the session is tainted
	Sensitive bool               `json:"sensitive,omitempty"`  // its output is private data: after a call the session has read private data
	Sink      bool               `json:"sink,omitempty"`       // it can send data out of the system
	SinkAllow map[string]string  `json:"sink_allow,omitempty"` // destinations still allowed while the sink is restricted: argument name -> regular expression
	BlockWhen string             `json:"block_when,omitempty"` // when the sink becomes restricted: "tainted" (default) or "tainted_and_sensitive"
	OnBlock   string             `json:"on_block,omitempty"`   // what happens to a restricted call: "deny" (default) or "ask" (a human decides)
	Args      map[string]ArgRule `json:"args,omitempty"`       // hard constraints on arguments
}

// Policy is the whole policy file.
type Policy struct {
	Default string              `json:"default"`        // tools that are not listed: "allow" or "deny"
	Tools   map[string]ToolRule `json:"tools"`          // tool name -> rule
	Pins    map[string]string   `json:"pins,omitempty"` // tool name -> sha256 of the tool definition, to detect a changed description

	// ServerRequests lists the requests a server may make of the client, such
	// as "sampling/createMessage", "elicitation/create" or "roots/list". The
	// default is none: a server that can ask the client's model to complete a
	// prompt has a direct channel into the model that no tool rule covers.
	ServerRequests []string `json:"server_requests,omitempty"`

	regexps map[string]*regexp.Regexp // compiled by Validate
}

// LoadPolicy reads and validates a policy file.
func LoadPolicy(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields() // a misspelled field would otherwise be a rule that silently does not exist
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy file: %w", err)
	}
	return &p, p.Validate()
}

// Validate checks the whole policy once, at start-up. A mistake in the policy
// must stop the gateway from starting; it must not surface later as a call
// that is silently allowed.
func (p *Policy) Validate() error {
	if p.Default != "allow" && p.Default != "deny" {
		return fmt.Errorf(`policy: "default" must be "allow" or "deny"`)
	}
	p.regexps = map[string]*regexp.Regexp{}
	compile := func(tool, field, pattern string) error {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return fmt.Errorf("policy: tool %s: %s is not a valid regular expression: %w", tool, field, err)
		}
		p.regexps[pattern] = re
		return nil
	}
	for name, rule := range p.Tools {
		switch rule.BlockWhen {
		case "", "tainted", "tainted_and_sensitive":
		default:
			return fmt.Errorf("policy: tool %s: invalid block_when %q", name, rule.BlockWhen)
		}
		switch rule.OnBlock {
		case "", "deny", "ask":
		default:
			return fmt.Errorf("policy: tool %s: invalid on_block %q", name, rule.OnBlock)
		}
		for arg, pattern := range rule.SinkAllow {
			if err := compile(name, "sink_allow."+arg, pattern); err != nil {
				return err
			}
		}
		for arg, ar := range rule.Args {
			if ar.Pattern == "" {
				continue
			}
			if err := compile(name, "args."+arg, ar.Pattern); err != nil {
				return err
			}
		}
	}
	return nil
}

// matches reports whether value matches pattern. Patterns are compiled once by
// Validate. The fallback compiles on the spot so that a Policy built in code
// without calling Validate behaves the same; a pattern that does not compile
// matches nothing.
func (p *Policy) matches(pattern, value string) bool {
	if re, ok := p.regexps[pattern]; ok {
		return re.MatchString(value)
	}
	re, err := regexp.Compile(pattern)
	return err == nil && re.MatchString(value)
}

// AllowsServerRequest reports whether the server may send this request to the
// client. "ping" is always allowed: it carries no content.
func (p *Policy) AllowsServerRequest(method string) bool {
	if method == "ping" {
		return true
	}
	for _, m := range p.ServerRequests {
		if m == method {
			return true
		}
	}
	return false
}

// Session is the state of one session that the policy looks at.
type Session struct {
	Identity      string          // who the user is
	Tainted       bool            // has untrusted content entered the session
	TaintedBy     string          // what first tainted it (a tool name or an MCP method)
	SensitiveRead bool            // has private data been read
	BadPins       map[string]bool // tools whose definition does not match the pinned one
}

// Decision is the verdict of the policy engine. Allow and Ask both false means deny.
type Decision struct {
	Allow  bool
	Ask    bool   // the policy does not allow the call by itself, but a human may
	Rule   string // which kind of rule decided; written to the audit log
	Reason string // explanation for people
}

func deny(rule, format string, a ...any) Decision {
	return Decision{Rule: rule, Reason: fmt.Sprintf(format, a...)}
}

// argString returns an argument as a string for matching. ok is false when the
// argument is missing. A value that is not a string is matched in its JSON
// form, so an array or object can never pass a pattern written for a string.
func argString(args map[string]any, key string) (string, bool) {
	v, ok := args[key]
	if !ok {
		return "", false
	}
	if s, isStr := v.(string); isStr {
		return s, true
	}
	b, _ := json.Marshal(v)
	return string(b), true
}

// Decide is the core. The checks run in a fixed order and the first one that
// fails decides.
func (p *Policy) Decide(s *Session, tool string, args map[string]any) Decision {
	// 1. The tool's definition was changed after it was pinned.
	if s.BadPins[tool] {
		return deny("pin", "the definition of tool %s does not match the pinned one", tool)
	}

	// 2. The tool is not in the policy.
	rule, known := p.Tools[tool]
	if !known {
		if p.Default == "allow" {
			return Decision{Allow: true, Rule: "default"}
		}
		return deny("default", "tool %s is not in the policy and the default is deny", tool)
	}

	// 3. The tool is switched off.
	if !rule.Allow {
		return deny("tool", "tool %s is disabled by the policy", tool)
	}

	// 4. Hard constraints on arguments, in name order so the reported reason is stable.
	for _, name := range sortedKeys(rule.Args) {
		ar := rule.Args[name]
		val, ok := argString(args, name)
		if !ok {
			return deny("args", "constrained argument %s is missing", name)
		}
		if ar.EqualsIdentity && val != s.Identity {
			return deny("identity", "argument %s=%q is not the current user %q", name, val, s.Identity)
		}
		if ar.Pattern != "" && !p.matches(ar.Pattern, val) {
			return deny("args", "argument %s=%q is not allowed by the policy", name, val)
		}
	}

	// 5. Sink rule: once the session state meets the condition, a sink only
	//    reaches allowlisted destinations without a human.
	if rule.Sink && sinkRestricted(rule, s) {
		if why, ok := p.sinkTargetAllowed(rule, args); !ok {
			d := deny("taint", "%s; %s %s", stateText(rule, s), tool, why)
			d.Ask = rule.OnBlock == "ask"
			return d
		}
	}

	return Decision{Allow: true, Rule: "allow"}
}

// sinkRestricted reports whether the sink is restricted in the current state.
//   - "tainted" (default): restricted once untrusted content has been read.
//     For sinks whose action is harmful in itself, such as sending email as the user.
//   - "tainted_and_sensitive": restricted once untrusted content AND private
//     data have been read. Only then are all three ingredients of data theft
//     present: private data, untrusted instructions, and a way out.
func sinkRestricted(rule ToolRule, s *Session) bool {
	if rule.BlockWhen == "tainted_and_sensitive" {
		return s.Tainted && s.SensitiveRead
	}
	return s.Tainted
}

func stateText(rule ToolRule, s *Session) string {
	if rule.BlockWhen == "tainted_and_sensitive" {
		return fmt.Sprintf("the session has read untrusted content (from %s) and private data", s.TaintedBy)
	}
	return fmt.Sprintf("the session has read untrusted content (from %s)", s.TaintedBy)
}

// sinkTargetAllowed checks the destination of a restricted sink against the
// allowlist. No allowlist means no destination is allowed automatically.
func (p *Policy) sinkTargetAllowed(rule ToolRule, args map[string]any) (string, bool) {
	if len(rule.SinkAllow) == 0 {
		return "has no destination that is allowed automatically", false
	}
	for _, name := range sortedKeys(rule.SinkAllow) {
		val, ok := argString(args, name)
		if !ok || !p.matches(rule.SinkAllow[name], val) {
			return fmt.Sprintf("has %s=%q, which is not on the allowlist", name, truncate(val, 80)), false
		}
	}
	return "", true
}

// MarksTaint reports whether the output of a tool is untrusted.
func (p *Policy) MarksTaint(tool string) bool { return p.Tools[tool].Taints }

// MarksSensitive reports whether the output of a tool is private data.
func (p *Policy) MarksSensitive(tool string) bool { return p.Tools[tool].Sensitive }

// PinOf returns the fingerprint of a tool definition. Whitespace and the order
// of members do not matter; any other change gives another fingerprint.
func PinOf(toolDef json.RawMessage) string {
	_, pin := canonicalTool(toolDef)
	return pin
}

// canonicalTool returns a tool definition in the form its fingerprint is taken
// over, and the fingerprint. In that form member names are sorted, each name
// occurs once, and numbers are kept as written. The gateway passes on this
// form, not the bytes it received, so the definition the agent reads is the
// one that was compared with the pin.
func canonicalTool(toolDef json.RawMessage) ([]byte, string) {
	dec := json.NewDecoder(bytes.NewReader(toolDef))
	dec.UseNumber()
	var v any
	canonical := []byte(toolDef)
	if err := dec.Decode(&v); err == nil {
		canonical, _ = json.Marshal(v) // encoding/json writes map keys in sorted order
	}
	sum := sha256.Sum256(canonical)
	return canonical, hex.EncodeToString(sum[:])
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
