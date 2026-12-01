package main

// inspect.go: what the gateway does with each MCP message.
//
// This file does not know how messages travel. A transport (stdio.go, http.go)
// hands every message to FromClient or FromServer and does what the returned
// Verdict says: pass a message on, answer the sender, or both.
//
// MCP messages are JSON-RPC 2.0. The gateway acts on these:
//
//	client -> server  tools/call             ask the policy; a call that is not allowed is
//	                                          answered here and never reaches the server
//	server -> client  answer to tools/call   update the session state (tainted, private data read)
//	server -> client  answer to tools/list   compare each tool definition with its pin and
//	                                          remove the tools that changed
//	server -> client  requests of its own    allowed only if the policy lists them
//
// Two rules keep these checks from being bypassed:
//
//  1. Fail closed. A message that is not exactly one well-formed JSON-RPC
//     object is not passed on, in either direction. Neither is an answer to a
//     request the gateway did not pass on.
//  2. The other side sees what was checked. The gateway never passes on the
//     bytes it received. It passes on a re-encoding of what it parsed, so a
//     second JSON parser cannot read a message differently than the gateway did.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// JSON-RPC error codes used in answers the gateway writes itself.
const (
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
)

// Verdict tells the transport what to do with one message.
type Verdict struct {
	Forward []byte // pass this on to the other side; nil means pass nothing on
	Reply   []byte // send this back to where the message came from; nil means no reply
}

// pending is a client request that was passed to the server and is not answered yet.
type pending struct {
	method string
	tool   string // set for tools/call
}

// maxServerRequests bounds how many requests of the server can wait for the
// client's answer in one session. Past it, further server requests are refused.
const maxServerRequests = 256

// Conn is one stream of JSON-RPC messages between a client and the server. It
// knows the session the messages belong to, and which requests on this stream
// still wait for an answer.
//
// Over stdio a gateway process has a single Conn for its whole life. Over HTTP
// every exchange (a POST and its response, or a GET stream) gets its own Conn
// from Exchange: all of them share the session, and each accepts answers only
// to the requests that travelled on it.
type Conn struct {
	*shared
	fromClient map[string]pending // client requests awaiting an answer, by normalized id
}

// shared is what all Conns of one session have in common. mu guards it and the
// fromClient map of every Conn that points to it.
type shared struct {
	mu         sync.Mutex
	name       string          // names the session in the audit log; empty over stdio
	state      Session         // what the policy looks at
	fromServer map[string]bool // server requests passed to the client and awaiting an answer
}

// NewConn starts a session for the given user.
func NewConn(identity string) *Conn {
	return &Conn{
		shared: &shared{
			state:      Session{Identity: identity, BadPins: map[string]bool{}},
			fromServer: map[string]bool{},
		},
		fromClient: map[string]pending{},
	}
}

// Exchange returns a Conn for one more stream of messages in the same session.
func (c *Conn) Exchange() *Conn {
	return &Conn{shared: c.shared, fromClient: map[string]pending{}}
}

// Inspector applies one policy to the messages of any number of sessions.
type Inspector struct {
	Policy          *Policy
	Approver        []string      // command that asks a human; empty means nobody can approve
	ApprovalTimeout time.Duration // how long to wait for the human; 0 means 60 seconds

	auditMu sync.Mutex
	Audit   io.Writer // one JSON object per line; nil means no audit log
}

// logFor writes an audit event that belongs to a session.
func (in *Inspector) logFor(c *Conn, event map[string]any) {
	if c.name != "" {
		event["session"] = c.name
	}
	in.log(event)
}

func (in *Inspector) log(event map[string]any) {
	if in.Audit == nil {
		return
	}
	event["ts"] = time.Now().UTC().Format(time.RFC3339Nano)
	line, _ := json.Marshal(event)
	in.auditMu.Lock()
	defer in.auditMu.Unlock()
	in.Audit.Write(append(line, '\n'))
}

// ---------------------------------------------------------------- client -> server

// FromClient handles one message sent by the agent.
func (in *Inspector) FromClient(c *Conn, raw []byte) Verdict {
	msg, err := parseMessage(raw)
	if err != nil {
		in.logFor(c, map[string]any{"event": "rejected", "from": "client", "reason": err.Error()})
		return Verdict{Reply: rpcError(nil, codeInvalidRequest, "gateway: message rejected: "+err.Error())}
	}

	switch {
	case msg.method == "tools/call":
		return in.toolCall(c, msg)

	case msg.method != "" && msg.id != "": // any other request: remember it so its answer is expected
		c.mu.Lock()
		_, inUse := c.fromClient[msg.id]
		if !inUse {
			c.fromClient[msg.id] = pending{method: msg.method}
		}
		c.mu.Unlock()
		if inUse {
			return Verdict{Reply: rpcError(msg.members["id"], codeInvalidRequest, "gateway: this request id is still in use")}
		}

	case msg.method == "": // an answer to a request the server made of the client
		c.mu.Lock()
		expected := c.fromServer[msg.id]
		delete(c.fromServer, msg.id)
		c.mu.Unlock()
		if !expected {
			in.logFor(c, map[string]any{"event": "rejected", "from": "client", "reason": "answer to a request the gateway did not pass on"})
			return Verdict{}
		}
	}
	return Verdict{Forward: encode(msg.members)}
}

// toolCall decides one tools/call. It is the only place where a tool call can
// be passed to the server.
func (in *Inspector) toolCall(c *Conn, msg *message) Verdict {
	rawID := msg.members["id"]
	if msg.id == "" {
		// A call without an id is a notification: the server may run the tool
		// and the gateway would never see an answer. Never pass it on.
		in.logFor(c, map[string]any{"event": "rejected", "from": "client", "reason": "tools/call without an id"})
		return Verdict{}
	}
	name, args, params, err := parseCallParams(msg.members["params"])
	if err != nil {
		in.logFor(c, map[string]any{"event": "call", "allow": false, "rule": "malformed", "reason": err.Error()})
		return Verdict{Reply: blockedResult(rawID, "malformed tools/call: "+err.Error())}
	}

	c.mu.Lock()
	if _, inUse := c.fromClient[msg.id]; inUse {
		c.mu.Unlock()
		return Verdict{Reply: rpcError(rawID, codeInvalidRequest, "gateway: this request id is still in use")}
	}
	d := in.Policy.Decide(&c.state, name, args)
	tainted, sensitive := c.state.Tainted, c.state.SensitiveRead
	if d.Allow {
		c.fromClient[msg.id] = pending{method: "tools/call", tool: name}
	}
	c.mu.Unlock()

	approval := ""
	if d.Ask { // the policy does not allow the call, but lets a human decide
		approval = in.askHuman(c.state.Identity, name, args, d.Reason)
		if approval == "approved" {
			d.Allow = true
			c.mu.Lock()
			c.fromClient[msg.id] = pending{method: "tools/call", tool: name}
			c.mu.Unlock()
		}
	}
	in.logFor(c, map[string]any{
		"event": "call", "tool": name, "args": args,
		"allow": d.Allow, "rule": d.Rule, "reason": d.Reason, "approval": approval,
		"tainted": tainted, "sensitive_read": sensitive,
	})
	if !d.Allow {
		reason := d.Reason
		if approval == "rejected" {
			reason += " (the user declined)"
		}
		return Verdict{Reply: blockedResult(rawID, reason)} // not passed on: the tool does not run
	}

	msg.members["params"] = encode(params) // the checked name and arguments, nothing else
	return Verdict{Forward: encode(msg.members)}
}

// parseCallParams reads the params of a tools/call. The name and arguments it
// returns for the policy are written back into params, so the server receives
// exactly the values that were checked.
func parseCallParams(raw json.RawMessage) (name string, args map[string]any, params map[string]json.RawMessage, err error) {
	if params, err = strictObject(raw); err != nil {
		return "", nil, nil, fmt.Errorf("params: %w", err)
	}
	if err = noLookalikes(params, "name", "arguments"); err != nil {
		return "", nil, nil, fmt.Errorf("params: %w", err)
	}
	if json.Unmarshal(params["name"], &name) != nil || name == "" {
		return "", nil, nil, errors.New("params.name must be a non-empty string")
	}
	args = map[string]any{}
	if rawArgs, present := params["arguments"]; present && !isNull(rawArgs) {
		if _, err = strictObject(rawArgs); err != nil {
			return "", nil, nil, fmt.Errorf("params.arguments: %w", err)
		}
		dec := json.NewDecoder(bytes.NewReader(rawArgs))
		dec.UseNumber() // keep numbers exactly as written
		if err = dec.Decode(&args); err != nil {
			return "", nil, nil, fmt.Errorf("params.arguments: %w", err)
		}
		params["arguments"] = encode(args)
	}
	params["name"] = encode(name)
	return name, args, params, nil
}

// askHuman hands a call to the external approver. The approver reads the call
// as JSON on standard input and exits with status 0 to approve. No approver,
// an error and a timeout all count as "no": the gateway fails closed.
func (in *Inspector) askHuman(identity, tool string, args map[string]any, reason string) string {
	if len(in.Approver) == 0 {
		return "unavailable"
	}
	timeout := in.ApprovalTimeout
	if timeout == 0 {
		timeout = 60 * time.Second
	}
	req, _ := json.Marshal(map[string]any{"tool": tool, "args": args, "reason": reason, "identity": identity})
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, in.Approver[0], in.Approver[1:]...)
	cmd.Stdin = bytes.NewReader(req)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return "rejected"
	}
	return "approved"
}

// ---------------------------------------------------------------- server -> client

// FromServer handles one message sent by the MCP server.
func (in *Inspector) FromServer(c *Conn, raw []byte) Verdict {
	msg, err := parseMessage(raw)
	if err != nil {
		in.logFor(c, map[string]any{"event": "rejected", "from": "server", "reason": err.Error()})
		return Verdict{}
	}

	if msg.method != "" {
		if msg.id == "" {
			return Verdict{Forward: encode(msg.members)} // a notification
		}
		// A request the server makes of the client, for example to have the
		// client's model complete a prompt. Allowed only if the policy says so.
		refusal := ""
		if !in.Policy.AllowsServerRequest(msg.method) {
			refusal = fmt.Sprintf("the policy does not allow the server request %q", msg.method)
		} else {
			c.mu.Lock()
			if len(c.fromServer) >= maxServerRequests {
				refusal = "too many server requests are waiting for an answer"
			} else {
				c.fromServer[msg.id] = true
			}
			c.mu.Unlock()
		}
		in.logFor(c, map[string]any{"event": "server_request", "method": msg.method, "allow": refusal == ""})
		if refusal != "" {
			return Verdict{Reply: rpcError(msg.members["id"], codeMethodNotFound, "gateway: "+refusal)}
		}
		return Verdict{Forward: encode(msg.members)}
	}

	// An answer. It has to answer a request this gateway passed on.
	c.mu.Lock()
	p, outstanding := c.fromClient[msg.id]
	delete(c.fromClient, msg.id)
	c.mu.Unlock()
	if !outstanding {
		in.logFor(c, map[string]any{"event": "rejected", "from": "server", "reason": "answer to a request that is not outstanding"})
		return Verdict{}
	}

	switch p.method {
	case "tools/call":
		in.afterCall(c, p.tool)
	case "tools/list":
		in.checkPins(c, msg)
	case "resources/read", "prompts/get":
		in.markTainted(c, p.method) // content chosen by the server enters the context
	}

	// Protocol 2026-07-28 has no server requests. A server asks by answering
	// "input_required" and listing its requests inside the result.
	if method, blocked := in.blockedInputRequest(msg); blocked {
		in.logFor(c, map[string]any{"event": "server_request", "method": method, "allow": false, "via": "input_required"})
		reason := fmt.Sprintf("the server asked the client for %q, which the policy does not allow", method)
		if p.method == "tools/call" {
			return Verdict{Forward: blockedResult(msg.members["id"], reason)}
		}
		return Verdict{Forward: rpcError(msg.members["id"], codeInvalidRequest, "gateway: "+reason)}
	}
	return Verdict{Forward: encode(msg.members)}
}

// afterCall updates the session once a tool has answered. Every answer counts:
// a normal result, a result flagged isError, and a JSON-RPC error can all
// carry text chosen by an attacker into the model's context.
func (in *Inspector) afterCall(c *Conn, tool string) {
	if in.Policy.MarksTaint(tool) {
		in.markTainted(c, tool)
	}
	if in.Policy.MarksSensitive(tool) {
		c.mu.Lock()
		first := !c.state.SensitiveRead
		c.state.SensitiveRead = true
		c.mu.Unlock()
		if first {
			in.logFor(c, map[string]any{"event": "sensitive_read", "source": tool})
		}
	}
}

func (in *Inspector) markTainted(c *Conn, source string) {
	c.mu.Lock()
	first := !c.state.Tainted
	if first {
		c.state.Tainted, c.state.TaintedBy = true, source
	}
	c.mu.Unlock()
	if first {
		in.logFor(c, map[string]any{"event": "taint", "source": source})
	}
}

// checkPins compares every tool in a tools/list answer with its pin and
// removes the tools that do not match, so the agent never reads a changed
// description. The tools that match are passed on in the form that was
// compared. Without pins in the policy it does nothing. A list the gateway
// cannot read is replaced by an empty one.
func (in *Inspector) checkPins(c *Conn, msg *message) {
	if len(in.Policy.Pins) == 0 {
		return
	}
	rawResult, isResult := msg.members["result"]
	if !isResult {
		return // an error answer: there is no list
	}
	result, err := strictObject(rawResult)
	var tools []json.RawMessage
	if err == nil {
		err = noLookalikes(result, "tools")
	}
	if err == nil {
		err = json.Unmarshal(result["tools"], &tools)
	}
	if err != nil {
		in.logFor(c, map[string]any{"event": "rejected", "from": "server", "reason": "unreadable tools/list result; all tools hidden"})
		msg.members["result"] = encode(map[string]any{"tools": []any{}})
		return
	}

	kept := make([]json.RawMessage, 0, len(tools))
	for _, t := range tools {
		name, ok := toolName(t)
		if !ok {
			in.logFor(c, map[string]any{"event": "pin_mismatch", "tool": "", "reason": "tool definition without a readable name"})
			continue
		}
		want, pinned := in.Policy.Pins[name]
		canonical, got := canonicalTool(t)
		if !pinned || want != got {
			c.mu.Lock()
			c.state.BadPins[name] = true
			c.mu.Unlock()
			in.logFor(c, map[string]any{"event": "pin_mismatch", "tool": name, "want": want, "got": got})
			continue // the agent does not get to see this definition
		}
		kept = append(kept, canonical) // the form the fingerprint was taken over
	}
	result["tools"] = encode(kept)
	msg.members["result"] = encode(result)
}

func toolName(def json.RawMessage) (string, bool) {
	fields, err := strictObject(def)
	if err != nil || noLookalikes(fields, "name") != nil {
		return "", false
	}
	var name string
	if json.Unmarshal(fields["name"], &name) != nil || name == "" {
		return "", false
	}
	return name, true
}

// blockedInputRequest reports whether an answer is an "input_required" result
// that carries a request the policy does not allow, and which one.
func (in *Inspector) blockedInputRequest(msg *message) (string, bool) {
	result, err := strictObject(msg.members["result"])
	if err != nil {
		return "", false
	}
	var resultType string
	if json.Unmarshal(result["resultType"], &resultType) != nil || resultType != "input_required" {
		return "", false
	}
	requests, err := strictObject(result["inputRequests"])
	if err != nil {
		return "", false // only requestState: nothing is asked of the client
	}
	for _, key := range sortedKeys(requests) {
		var method string
		if fields, err := strictObject(requests[key]); err == nil {
			json.Unmarshal(fields["method"], &method)
		}
		if !in.Policy.AllowsServerRequest(method) {
			return method, true
		}
	}
	return "", false
}

// ---------------------------------------------------------------- strict JSON

// message is one parsed JSON-RPC message.
type message struct {
	members map[string]json.RawMessage
	method  string // "" for an answer
	id      string // normalized id; "" for a notification
}

var rpcMembers = []string{"jsonrpc", "id", "method", "params", "result", "error"}

// parseMessage reads one JSON-RPC 2.0 message. It refuses anything that two
// parsers could read in two ways and anything that is neither a request, a
// notification nor an answer. Members that JSON-RPC does not define are left
// out: the gateway does not look at them, so it does not pass them on either.
func parseMessage(raw []byte) (*message, error) {
	all, err := strictObject(raw)
	if err != nil {
		return nil, err
	}
	if err := noLookalikes(all, rpcMembers...); err != nil {
		return nil, err
	}
	members := map[string]json.RawMessage{}
	for _, name := range rpcMembers {
		if value, present := all[name]; present {
			members[name] = value
		}
	}

	var version string
	if json.Unmarshal(members["jsonrpc"], &version) != nil || version != "2.0" {
		return nil, errors.New(`"jsonrpc" must be "2.0"`)
	}
	msg := &message{members: members}
	if m, present := members["method"]; present {
		if json.Unmarshal(m, &msg.method) != nil || msg.method == "" {
			return nil, errors.New(`"method" must be a non-empty string`)
		}
	}
	if id, present := members["id"]; present && !isNull(id) {
		if msg.id, err = normalizeID(id); err != nil {
			return nil, err
		}
	}

	_, hasResult := members["result"]
	rawError, hasError := members["error"]
	switch {
	case msg.method != "": // a request or a notification
		if hasResult || hasError {
			return nil, errors.New("a request cannot carry a result or an error")
		}
	case msg.id == "":
		return nil, errors.New("neither a request nor an answer to one")
	case hasResult == hasError:
		return nil, errors.New("an answer carries either a result or an error")
	case hasError:
		if _, err := strictObject(rawError); err != nil {
			return nil, errors.New(`"error" must be an object`)
		}
	}
	return msg, nil
}

// strictObject decodes a JSON object into its members. It refuses input that
// is not exactly one object (for example a JSON-RPC batch, which is an array),
// trailing data, and an object that uses the same member name twice. Parsers
// disagree about which of two equal names wins.
func strictObject(raw []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, errors.New("not valid JSON")
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, errors.New("not a JSON object")
	}
	members := map[string]json.RawMessage{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, errors.New("not valid JSON")
		}
		key, _ := keyTok.(string)
		if _, twice := members[key]; twice {
			return nil, fmt.Errorf("member %q appears twice", key)
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, errors.New("not valid JSON")
		}
		members[key] = value
	}
	if _, err := dec.Token(); err != nil { // the closing brace
		return nil, errors.New("not valid JSON")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("data after the JSON object")
	}
	return members, nil
}

// noLookalikes refuses a member whose name differs from one of the given names
// only by letter case, such as "Method". Go's encoding/json would treat it as
// the same field; most other parsers treat it as a different one.
func noLookalikes(members map[string]json.RawMessage, names ...string) error {
	for key := range members {
		for _, name := range names {
			if key != name && strings.EqualFold(key, name) {
				return fmt.Errorf("member %q can be mistaken for %q", key, name)
			}
		}
	}
	return nil
}

// normalizeID turns a JSON-RPC id into a map key. Numbers are normalized so
// that 1, 1.0 and 1e0 are the same id: a client that compares ids as numbers
// accepts any of them as the answer to request 1, so the gateway must too.
func normalizeID(raw json.RawMessage) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", errors.New(`"id" is not valid JSON`)
	}
	switch id := v.(type) {
	case string:
		return "s:" + id, nil
	case json.Number:
		text := id.String()
		if !strings.ContainsAny(text, ".eE") {
			if text == "-0" {
				text = "0"
			}
			return "n:" + text, nil // an integer literal, kept exactly
		}
		f, err := strconv.ParseFloat(text, 64)
		if err != nil {
			return "", errors.New(`"id" is not a usable number`)
		}
		if f == float64(int64(f)) && f > -1e15 && f < 1e15 {
			return "n:" + strconv.FormatInt(int64(f), 10), nil
		}
		return "n:" + strconv.FormatFloat(f, 'g', -1, 64), nil
	}
	return "", errors.New(`"id" must be a string or a number`)
}

func isNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

// encode writes v as one line of JSON. Member names come out sorted and each
// name once, whatever the input looked like.
func encode(v any) json.RawMessage {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return json.RawMessage("null")
	}
	return bytes.TrimRight(buf.Bytes(), "\n")
}

// blockedResult is the answer the agent gets for a call that did not run. It
// has the shape of a failed tool result, so the model reads the reason and can
// tell the user.
func blockedResult(id json.RawMessage, reason string) []byte {
	if id == nil {
		id = json.RawMessage("null")
	}
	return encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result": map[string]any{
			"content":    []map[string]any{{"type": "text", "text": "[gateway] blocked: " + reason}},
			"isError":    true,
			"resultType": "complete",
		},
	})
}

func rpcError(id json.RawMessage, code int, text string) []byte {
	if id == nil {
		id = json.RawMessage("null")
	}
	return encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": code, "message": text},
	})
}
