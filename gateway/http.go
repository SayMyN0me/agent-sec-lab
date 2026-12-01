package main

// http.go: the HTTP transport ("Streamable HTTP" in the MCP specification).
//
//	without the gateway:  agent (MCP client) --HTTP--> MCP server
//	with the gateway:     agent (MCP client) --HTTP--> gateway --HTTP--> MCP server
//
// The agent is given the gateway's address instead of the server's. Every
// message goes through the same Inspector as over stdio; this file only moves
// messages. What is different from stdio:
//
//   - No connection lasts as long as a session, so the gateway needs another
//     way to know which requests belong together. It uses the path of the URL
//     the agent connects to: requests to the same path share one session's
//     state. It does not use Mcp-Session-Id, because the server chooses that
//     value: a server could hand out a new one to make the gateway forget what
//     the session has read. Protocol 2026-07-28 has no session id at all.
//   - An answer arrives on the HTTP response of the request it answers, so
//     every exchange gets its own Conn and accepts answers to its own request
//     only.
//   - HTTP headers can repeat what the body says (Mcp-Method, Mcp-Name). The
//     server gets these headers written from the message the gateway checked,
//     never the ones the gateway received.
//   - A body the gateway cannot inspect is not passed on, in either direction:
//     not a compressed one, not a redirect, not an error page.
//
// Not supported: resuming a broken event stream (event ids are not passed on,
// so a client does not try), Mcp-Param-* headers, and the older HTTP+SSE
// transport of protocol 2024-11-05.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"time"
)

const (
	codeInternal   = -32603
	maxSessions    = 1024 // sessions are never forgotten, so their number is bounded
	maxSessionName = 256
)

type httpGateway struct {
	inspector *Inspector
	identity  string
	upstream  string          // URL of the MCP server's endpoint
	client    *http.Client    // never follows redirects, never asks for compression
	origins   map[string]bool // browser origins that may call the gateway
	loopback  bool            // the listener is on a loopback address: check the Host header

	mu       sync.Mutex
	sessions map[string]*Conn // by URL path
}

func newHTTPGateway(inspector *Inspector, identity, upstream string, origins []string) (*httpGateway, error) {
	u, err := url.Parse(upstream)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("-upstream must be an http or https URL, got %q", upstream)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DisableCompression = true
	g := &httpGateway{
		inspector: inspector,
		identity:  identity,
		upstream:  upstream,
		client:    &http.Client{Transport: transport, CheckRedirect: noRedirect},
		origins:   map[string]bool{},
		sessions:  map[string]*Conn{},
	}
	for _, o := range origins {
		g.origins[o] = true
	}
	return g, nil
}

// noRedirect makes the HTTP client hand back a redirect instead of following it.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// serveHTTP listens on the given address until the process is stopped.
func serveHTTP(inspector *Inspector, identity, listen, upstream string, origins []string) error {
	g, err := newHTTPGateway(inspector, identity, upstream, origins)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	if addr, ok := ln.Addr().(*net.TCPAddr); ok {
		g.loopback = addr.IP.IsLoopback()
	}
	fmt.Fprintf(os.Stderr, "gateway: listening on http://%s, passing messages to %s\n", ln.Addr(), upstream)
	if !g.loopback {
		fmt.Fprintln(os.Stderr, "gateway: warning: this address can be reached from other machines, and the gateway does not authenticate its callers")
	}
	server := &http.Server{Handler: g, ReadHeaderTimeout: 10 * time.Second}
	return server.Serve(ln)
}

func (g *httpGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if status, reason := g.refuse(r); status != 0 {
		g.inspector.log(map[string]any{"event": "rejected", "from": "client", "reason": reason})
		writeJSON(w, status, rpcError(nil, codeInvalidRequest, "gateway: "+reason))
		return
	}
	base, ok := g.session(path.Clean("/" + r.URL.Path))
	if !ok {
		writeJSON(w, http.StatusServiceUnavailable, rpcError(nil, codeInternal, "gateway: too many sessions"))
		return
	}
	c := base.Exchange() // answers on this exchange can only answer what this exchange asked
	switch r.Method {
	case http.MethodPost:
		g.post(w, r, c)
	case http.MethodGet: // the stream on which a server sends messages of its own
		g.passOn(w, r, c, nil, nil)
	case http.MethodDelete: // the client ends its MCP session; the gateway keeps what it knows
		g.passOn(w, r, c, nil, nil)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		writeJSON(w, http.StatusMethodNotAllowed, rpcError(nil, codeInvalidRequest, "gateway: method not allowed"))
	}
}

// refuse decides whether a request is looked at at all. It returns the HTTP
// status and the reason, or 0.
func (g *httpGateway) refuse(r *http.Request) (int, string) {
	// A web page the user happens to have open must not be able to reach a
	// gateway on this machine: neither directly (Origin) nor by pointing its
	// own host name at 127.0.0.1 (Host).
	if g.loopback && !isLoopbackHost(r.Host) {
		return http.StatusForbidden, "the Host header does not name this machine"
	}
	if origin := r.Header.Get("Origin"); origin != "" && !g.origins[origin] {
		return http.StatusForbidden, "this origin is not allowed"
	}
	if len(r.URL.Path) > maxSessionName {
		return http.StatusRequestURITooLong, "the path is too long"
	}
	for name, values := range r.Header {
		if !strings.HasPrefix(name, "Mcp-") {
			continue
		}
		if len(values) > 1 { // a first-copy reader and a last-copy reader would disagree
			return http.StatusBadRequest, "the header " + name + " is given more than once"
		}
		if strings.HasPrefix(name, "Mcp-Param-") {
			// These repeat tool arguments. The gateway would have to pass on values it did not check.
			return http.StatusBadRequest, "Mcp-Param-* headers are not supported"
		}
	}
	if r.Header.Get("Content-Encoding") != "" {
		return http.StatusUnsupportedMediaType, "a compressed request body is not supported"
	}
	return 0, ""
}

func isLoopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// session returns the session named by a URL path, starting it if needed.
func (g *httpGateway) session(name string) (*Conn, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if c, ok := g.sessions[name]; ok {
		return c, true
	}
	if len(g.sessions) >= maxSessions {
		return nil, false
	}
	c := NewConn(g.identity)
	c.name = name
	g.sessions[name] = c
	return c, true
}

// post handles one message from the agent.
func (g *httpGateway) post(w http.ResponseWriter, r *http.Request, c *Conn) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(maxMessageBytes)))
	if err != nil {
		var tooLarge *http.MaxBytesError
		status, reason := http.StatusBadRequest, "the request body could not be read"
		if errors.As(err, &tooLarge) {
			status, reason = http.StatusRequestEntityTooLarge, "message larger than the limit"
		}
		g.inspector.logFor(c, map[string]any{"event": "rejected", "from": "client", "reason": reason})
		writeJSON(w, status, rpcError(nil, codeInvalidRequest, "gateway: "+reason))
		return
	}

	v := g.inspector.FromClient(c, body)
	if v.Forward == nil { // answered here: a blocked call, or a message the gateway refuses
		switch {
		case v.Reply == nil:
			writeJSON(w, http.StatusBadRequest, rpcError(nil, codeInvalidRequest, "gateway: the message was not passed on"))
		case isRPCError(v.Reply):
			writeJSON(w, http.StatusBadRequest, v.Reply)
		default:
			writeJSON(w, http.StatusOK, v.Reply)
		}
		return
	}
	msg, err := parseMessage(v.Forward) // what the server is about to receive
	if err != nil {
		writeJSON(w, http.StatusBadRequest, rpcError(nil, codeInvalidRequest, "gateway: the message was not passed on"))
		return
	}
	g.passOn(w, r, c, msg, v.Forward)
}

// passOn sends one request to the server and relays the response. msg and
// body are the checked message of a POST; both are nil for GET and DELETE.
func (g *httpGateway) passOn(w http.ResponseWriter, r *http.Request, c *Conn, msg *message, body []byte) {
	var id json.RawMessage // of the request the agent is waiting on, if any
	if msg != nil && msg.method != "" && msg.id != "" {
		id = msg.members["id"]
	}
	fail := func(status int, reason string) {
		g.inspector.logFor(c, map[string]any{"event": "rejected", "from": "server", "reason": reason})
		writeJSON(w, status, rpcError(id, codeInternal, "gateway: "+reason))
	}

	resp, err := g.send(r.Context(), r.Method, r.Header, msg, body)
	if err != nil {
		fail(http.StatusBadGateway, "the MCP server could not be reached")
		return
	}
	defer resp.Body.Close()
	copyHeaders(w.Header(), resp.Header)

	kind, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	status := resp.StatusCode
	switch {
	case resp.Header.Get("Content-Encoding") != "":
		fail(http.StatusBadGateway, "the MCP server sent a compressed body")

	case status >= 300 && status < 400:
		// Following it, or letting the agent follow it, would lead around the gateway.
		fail(http.StatusBadGateway, "the MCP server answered with a redirect")

	case status == http.StatusOK && kind == "text/event-stream":
		g.relayStream(w, r, c, resp.Body)

	case msg == nil:
		// A GET that got no stream (a server that has none answers 405), or a
		// DELETE. Only the status goes on.
		w.WriteHeader(status)

	case kind == "application/json":
		problem := http.StatusBadGateway
		if status >= 400 {
			problem = status // the server already reported a failure: keep its status
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxMessageBytes)+1))
		if err != nil || len(data) > maxMessageBytes {
			fail(problem, "the MCP server's answer could not be read")
			return
		}
		// A server that refuses a request before reading its id answers with
		// "id": null. On HTTP that error can only belong to this request.
		v := g.inspector.FromServer(c, withRequestID(data, id))
		if v.Forward == nil {
			fail(problem, "the MCP server's answer was not passed on")
			return
		}
		writeJSON(w, status, v.Forward)

	case status >= 400:
		// An error without a JSON-RPC body, such as an HTML error page or an
		// authentication challenge. The status and headers go on, the body does not.
		fail(status, fmt.Sprintf("the MCP server answered HTTP %d", status))

	case id == nil:
		// Nothing to relay: the server accepted a notification or an answer.
		w.WriteHeader(status)

	default:
		fail(http.StatusBadGateway, "the MCP server answered a request without a JSON-RPC message")
	}
}

// send builds the request for the server. It carries the agent's headers,
// except those that describe a single hop and those the gateway writes itself.
func (g *httpGateway) send(ctx context.Context, method string, from http.Header, msg *message, body []byte) (*http.Response, error) {
	var payload io.Reader
	if body != nil {
		payload = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, g.upstream, payload)
	if err != nil {
		return nil, err
	}
	copyHeaders(req.Header, from)
	req.Header.Set("Accept-Encoding", "identity") // the gateway has to read the answer
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "application/json, text/event-stream")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	// Protocol 2026-07-28 repeats the method, and the name of the tool, prompt
	// or resource, in headers, so that a server or a load balancer in front of
	// it can route without reading the body. Whoever acts on these headers
	// must see what the gateway checked: they are written from the message.
	if msg != nil && msg.method != "" && from.Get("Mcp-Method") != "" {
		req.Header.Set("Mcp-Method", encodeHeaderValue(msg.method))
		if name, ok := routedName(msg); ok {
			req.Header.Set("Mcp-Name", encodeHeaderValue(name))
		}
	}
	return g.client.Do(req)
}

// notCopied lists the headers that are not passed on in either direction:
// those that belong to one hop, those that describe a body the gateway
// re-encodes, and those the gateway writes itself.
var notCopied = map[string]bool{
	"Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true, "Proxy-Authorization": true,
	"Proxy-Connection": true, "Te": true, "Trailer": true, "Transfer-Encoding": true, "Upgrade": true,
	"Host": true, "Content-Length": true, "Content-Type": true, "Content-Encoding": true,
	"Accept-Encoding": true, "Origin": true,
	// The gateway never passes a redirect on, and does not support resuming a stream.
	"Location": true, "Last-Event-Id": true,
	// Written from the checked message, see send.
	"Mcp-Method": true, "Mcp-Name": true,
}

func copyHeaders(to, from http.Header) {
	perHop := map[string]bool{} // a Connection header can name more headers of this hop
	for _, value := range from.Values("Connection") {
		for _, name := range strings.Split(value, ",") {
			perHop[http.CanonicalHeaderKey(strings.TrimSpace(name))] = true
		}
	}
	for name, values := range from {
		if notCopied[name] || perHop[name] {
			continue
		}
		to[name] = append([]string(nil), values...)
	}
}

// routedName returns the value protocol 2026-07-28 mirrors in the Mcp-Name header.
func routedName(msg *message) (string, bool) {
	key := map[string]string{"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}[msg.method]
	if key == "" {
		return "", false
	}
	params, err := strictObject(msg.members["params"])
	if err != nil {
		return "", false
	}
	var name string
	if json.Unmarshal(params[key], &name) != nil {
		return "", false
	}
	return name, true
}

// encodeHeaderValue writes a string the way MCP puts it in an HTTP header:
// unchanged if it is printable ASCII without surrounding spaces, otherwise as
// base64 between "=?base64?" and "?=".
func encodeHeaderValue(v string) string {
	plain := v == strings.TrimSpace(v) &&
		!(len(v) >= len("=?base64??=") && strings.HasPrefix(v, "=?base64?") && strings.HasSuffix(v, "?="))
	for i := 0; i < len(v) && plain; i++ {
		plain = v[i] >= 0x20 && v[i] <= 0x7e
	}
	if plain {
		return v
	}
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(v)) + "?="
}

// withRequestID gives a JSON-RPC error that has no id the id of the request it
// answers. Anything else is returned unchanged.
func withRequestID(data []byte, id json.RawMessage) []byte {
	members, err := strictObject(data)
	if err != nil || id == nil {
		return data
	}
	if _, err := strictObject(members["error"]); err != nil {
		return data // not a JSON-RPC error
	}
	if current, present := members["id"]; !present || isNull(current) {
		members["id"] = id
		return encode(members)
	}
	return data
}

func isRPCError(message []byte) bool {
	members, err := strictObject(message)
	if err != nil {
		return false
	}
	_, is := members["error"]
	return is
}

func writeJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(body)
}

// ---------------------------------------------------------------- event streams

// relayStream passes on a response that is a stream of events (SSE). A server
// answers this way when it wants to send other messages before the answer:
// progress, log lines, or requests of its own.
//
// The gateway does not copy the stream. It reads each event, inspects the
// message in it, and writes a new event for every message it passes on.
func (g *httpGateway) relayStream(w http.ResponseWriter, r *http.Request, c *Conn, stream io.Reader) {
	w.Header().Set("Content-Type", "text/event-stream")
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-cache")
	}
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	flush := func() {
		if flusher != nil {
			flusher.Flush()
		}
	}
	flush()

	readEvents(stream,
		func(data []byte) {
			v := g.inspector.FromServer(c, data)
			if v.Forward != nil && !bytes.ContainsAny(v.Forward, "\r\n") {
				w.Write([]byte("event: message\ndata: "))
				w.Write(v.Forward)
				w.Write([]byte("\n\n"))
				flush()
			}
			if v.Reply != nil { // the gateway's refusal of a request the server made
				go g.answerServer(r.Header.Clone(), v.Reply)
			}
		},
		func() { // a comment: servers send them so that an idle connection is not closed
			w.Write([]byte(": keep-alive\n\n"))
			flush()
		},
		func() {
			g.inspector.logFor(c, map[string]any{"event": "rejected", "from": "server", "reason": "message larger than the limit"})
		})
}

// answerServer posts the gateway's own answer to a request the server made.
func (g *httpGateway) answerServer(from http.Header, reply []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if resp, err := g.send(ctx, http.MethodPost, from, nil, reply); err == nil {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
	}
}

// readEvents reads a stream of server-sent events. It calls onData with the
// data of every "message" event that has data, and onComment for every comment
// line. Lines may end in LF, CR or CRLF. Event ids and retry times are ignored:
// they serve to resume a broken stream. An event larger than maxMessageBytes is
// skipped and reported through oversized.
func readEvents(r io.Reader, onData func([]byte), onComment func(), oversized func()) {
	br := bufio.NewReaderSize(r, 64<<10)
	var line, data []byte
	kind := ""
	hasData := false  // the event has a data field
	tooLong := false  // the event is over the limit: the rest of it is read and thrown away
	nonEmpty := false // the current line has at least one byte
	afterCR := false  // the previous byte was a CR

	endOfLine := func() {
		switch {
		case !nonEmpty: // a blank line ends the event
			payload := bytes.TrimSpace(data)
			if tooLong {
				oversized()
			} else if hasData && len(payload) > 0 && (kind == "" || kind == "message") {
				onData(payload)
			}
			data, kind, hasData, tooLong = nil, "", false, false
		case tooLong:
		case line[0] == ':':
			onComment()
		default:
			field, value, _ := bytes.Cut(line, []byte(":"))
			value = bytes.TrimPrefix(value, []byte(" "))
			switch string(field) {
			case "event":
				kind = string(value)
			case "data":
				hasData = true
				data = append(append(data, value...), '\n')
			}
		}
		line, nonEmpty = line[:0], false
	}

	for {
		b, err := br.ReadByte()
		if err != nil {
			return // an event that was not ended by a blank line is not delivered
		}
		if afterCR {
			afterCR = false
			if b == '\n' {
				continue // the LF of a CRLF
			}
		}
		if b == '\r' || b == '\n' {
			afterCR = b == '\r'
			endOfLine()
			continue
		}
		nonEmpty = true
		if tooLong {
			continue
		}
		line = append(line, b)
		if len(line)+len(data) > maxMessageBytes {
			tooLong, line, data = true, line[:0], nil
		}
	}
}

// ---------------------------------------------------------------- pins

// pinsOverHTTP acts as an MCP client just long enough to ask the server for
// its tool list. It first tries the handshake of the protocol versions up to
// 2025-11-25, then the single self-contained request of 2026-07-28.
func pinsOverHTTP(upstream string) (map[string]string, error) {
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: noRedirect}
	header := http.Header{}

	// call posts one message and returns the answer with the given id; with an
	// empty id it expects none.
	call := func(message map[string]any, id string) (map[string]json.RawMessage, error) {
		body, _ := json.Marshal(message)
		req, err := http.NewRequest(http.MethodPost, upstream, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header = header.Clone()
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Accept-Encoding", "identity")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if session := resp.Header.Get("Mcp-Session-Id"); session != "" {
			header.Set("Mcp-Session-Id", session)
		}
		if id == "" {
			return nil, nil
		}

		var answer map[string]json.RawMessage
		look := func(data []byte) {
			if msg, err := parseMessage(data); err == nil && msg.method == "" && msg.id == id && answer == nil {
				answer = msg.members
			}
		}
		if kind, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); kind == "text/event-stream" {
			readEvents(resp.Body, look, func() {}, func() {})
		} else {
			data, _ := io.ReadAll(io.LimitReader(resp.Body, int64(maxMessageBytes)))
			look(data)
		}
		if answer == nil {
			return nil, fmt.Errorf("the server did not answer %v (HTTP %d)", message["method"], resp.StatusCode)
		}
		if failure, failed := answer["error"]; failed {
			return nil, fmt.Errorf("the server refused %v: %s", message["method"], failure)
		}
		return answer, nil
	}

	clientInfo := map[string]any{"name": "gateway-pin", "version": "0"}
	handshake := func() (map[string]json.RawMessage, error) {
		answer, err := call(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{
			"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": clientInfo,
		}}, "n:1")
		if err != nil {
			return nil, err
		}
		var result struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		json.Unmarshal(answer["result"], &result)
		if result.ProtocolVersion != "" {
			header.Set("Mcp-Protocol-Version", result.ProtocolVersion)
		}
		if _, err := call(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}, ""); err != nil {
			return nil, err
		}
		return call(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, "n:2")
	}
	selfContained := func() (map[string]json.RawMessage, error) {
		const version = "2026-07-28"
		header = http.Header{"Mcp-Protocol-Version": {version}, "Mcp-Method": {"tools/list"}}
		return call(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": map[string]any{
			"_meta": map[string]any{
				"io.modelcontextprotocol/protocolVersion":    version,
				"io.modelcontextprotocol/clientCapabilities": map[string]any{},
				"io.modelcontextprotocol/clientInfo":         clientInfo,
			},
		}}, "n:1")
	}

	answer, err := handshake()
	if err != nil {
		var second error
		if answer, second = selfContained(); second != nil {
			return nil, fmt.Errorf("cannot get the tool list: with a handshake: %v; with protocol 2026-07-28: %v", err, second)
		}
	} else if header.Get("Mcp-Session-Id") != "" { // end the session the handshake opened
		if req, err := http.NewRequest(http.MethodDelete, upstream, nil); err == nil {
			req.Header = header.Clone()
			if resp, err := client.Do(req); err == nil {
				resp.Body.Close()
			}
		}
	}
	return pinsOf(answer["result"])
}
