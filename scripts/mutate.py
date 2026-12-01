"""Mutation check for the gateway.

The unit tests pass, but would they notice if a check were missing? This script
answers that: it breaks the gateway in one place at a time (each entry of M is
one way to break it), runs the tests against the broken copy, and reports every
breakage the tests did not catch. The working tree is never modified.

Run from the project root:
    python scripts/mutate.py              # all of them (a few minutes)
    python scripts/mutate.py "redirect"   # only the entries whose description contains this text
    python scripts/mutate.py -v           # also list the ones that were caught, with the failing tests

An entry is (file, what the breakage means, text to find, replacement). The
text must occur exactly once in the file; when the code changes and it no
longer does, the entry is reported as PATTERN and has to be updated.
"""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "gateway")
# The HTTP tests talk to 127.0.0.1: keep a proxy configured in the environment out of it.
ENV = dict(os.environ, NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost")

M = [
 # ---- http.go: the HTTP transport
 ("http.go", "every request starts a fresh session",
  "\tif c, ok := g.sessions[name]; ok {\n\t\treturn c, true\n\t}\n", ""),
 ("http.go", "session name is the raw path",
  'g.session(path.Clean("/" + r.URL.Path))', 'g.session(r.URL.Path + path.Clean(""))'),
 ("http.go", "exchanges share their pending requests",
  "c := base.Exchange() //", "c := base //"),
 ("http.go", "Mcp-Method copied from the client",
  'req.Header.Set("Mcp-Method", encodeHeaderValue(msg.method))', 'req.Header.Set("Mcp-Method", from.Get("Mcp-Method"))'),
 ("http.go", "Mcp-Name copied from the client",
  'req.Header.Set("Mcp-Name", encodeHeaderValue(name))', 'req.Header.Set("Mcp-Name", from.Get("Mcp-Name")+name[:0])'),
 ("http.go", "Mcp-Name not encoded",
  'req.Header.Set("Mcp-Name", encodeHeaderValue(name))', 'req.Header.Set("Mcp-Name", name)'),
 ("http.go", "routing headers passed through untouched",
  '\t"Mcp-Method": true, "Mcp-Name": true,\n}', '}'),
 ("http.go", "stream events are copied without inspection",
  "\t\t\tv := g.inspector.FromServer(c, data)\n\t\t\tif v.Forward != nil && !bytes.ContainsAny",
  "\t\t\tv := Verdict{Forward: data}\n\t\t\tif v.Forward != nil && !bytes.ContainsAny"),
 ("http.go", "stream forwards the received bytes, not the checked ones",
  "\t\t\t\tw.Write(v.Forward)\n\t\t\t\tw.Write([]byte(\"\\n\\n\"))", "\t\t\t\tw.Write(data)\n\t\t\t\tw.Write([]byte(\"\\n\\n\"))"),
 ("http.go", "refusals of server requests are not sent back",
  "\t\t\t\tgo g.answerServer(r.Header.Clone(), v.Reply)\n", "\t\t\t\t_ = v.Reply\n"),
 ("http.go", "only LF ends an SSE line",
  "if b == '\\r' || b == '\\n' {\n\t\t\tafterCR = b == '\\r'", "if b == '\\n' {\n\t\t\tafterCR = b == '\\r'"),
 ("http.go", "every SSE event type is delivered",
  '(kind == "" || kind == "message")', '(kind == "" || kind != "")'),
 ("http.go", "oversized SSE events are not dropped",
  "\t\tif len(line)+len(data) > maxMessageBytes {\n\t\t\ttooLong, line, data = true, line[:0], nil\n\t\t}\n", ""),
 ("http.go", "Host header not checked",
  "if g.loopback && !isLoopbackHost(r.Host) {", "if false && !isLoopbackHost(r.Host) {"),
 ("http.go", "Origin not checked",
  'origin != "" && !g.origins[origin]', 'origin != "" && false'),
 ("http.go", "Mcp-Param-* headers accepted",
  'if strings.HasPrefix(name, "Mcp-Param-") {', 'if false {'),
 ("http.go", "repeated MCP headers accepted",
  "if len(values) > 1 {", "if len(values) > 100 {"),
 ("http.go", "compressed request bodies accepted",
  'if r.Header.Get("Content-Encoding") != "" {\n\t\treturn http.StatusUnsupportedMediaType', 'if false {\n\t\treturn http.StatusUnsupportedMediaType'),
 ("http.go", "redirects are followed",
  "client:    &http.Client{Transport: transport, CheckRedirect: noRedirect},", "client:    &http.Client{Transport: transport},"),
 ("http.go", "redirects are passed on",
  "case status >= 300 && status < 400:", "case false:"),
 ("http.go", "Location header passed on",
  '\t"Location": true, "Last-Event-Id": true,\n', '\t"Last-Event-Id": true,\n'),
 ("http.go", "Last-Event-Id passed on",
  '\t"Location": true, "Last-Event-Id": true,\n', '\t"Location": true,\n'),
 ("http.go", "bodies marked as compressed are read anyway",
  'case resp.Header.Get("Content-Encoding") != "":', "case false:"),
 ("http.go", "errors without an id are not matched to the request",
  "v := g.inspector.FromServer(c, withRequestID(data, id))", "v := g.inspector.FromServer(c, data)"),
 ("http.go", "an unread answer is passed on",
  "\t\tif v.Forward == nil {\n\t\t\tfail(problem, \"the MCP server's answer was not passed on\")\n\t\t\treturn\n\t\t}\n\t\twriteJSON(w, status, v.Forward)",
  "\t\tif v.Forward == nil {\n\t\t\tv.Forward = data\n\t\t}\n\t\twriteJSON(w, status, v.Forward)"),
 ("http.go", "error pages are passed on",
  "\t\tfail(status, fmt.Sprintf(\"the MCP server answered HTTP %d\", status))",
  "\t\tw.WriteHeader(status)\n\t\tio.Copy(w, resp.Body)"),
 ("http.go", "non-JSON 200 bodies are passed on",
  "\t\tfail(http.StatusBadGateway, \"the MCP server answered a request without a JSON-RPC message\")",
  "\t\tw.WriteHeader(status)\n\t\tio.Copy(w, resp.Body)"),
 ("http.go", "session limit removed",
  "if len(g.sessions) >= maxSessions {", "if false {"),
 ("http.go", "request size limit removed",
  "http.MaxBytesReader(w, r.Body, int64(maxMessageBytes))", "r.Body"),
 ("http.go", "dropped client messages answered 202",
  '\t\tcase v.Reply == nil:\n\t\t\twriteJSON(w, http.StatusBadRequest,', '\t\tcase v.Reply == nil:\n\t\t\twriteJSON(w, http.StatusAccepted,'),
 ("http.go", "GET errors relayed with a body",
  "\tcase msg == nil:\n", "\tcase false:\n"),
 # ---- inspect.go: parsing and bookkeeping
 ("inspect.go", "jsonrpc version not required",
  'if json.Unmarshal(members["jsonrpc"], &version) != nil || version != "2.0" {', 'if json.Unmarshal(members["jsonrpc"], &version) != nil && version != "" {'),
 ("inspect.go", "an answer may carry both result and error",
  "case hasResult == hasError:", "case !hasResult && !hasError:"),
 ("inspect.go", "an answer may carry neither result nor error",
  "case hasResult == hasError:", "case hasResult && hasError:"),
 ("inspect.go", "error may be any JSON value",
  "\t\tif _, err := strictObject(rawError); err != nil {\n\t\t\treturn nil, errors.New(`\"error\" must be an object`)\n\t\t}\n", "\t\t_ = rawError\n"),
 ("inspect.go", "a request may carry a result",
  "\t\tif hasResult || hasError {\n\t\t\treturn nil, errors.New(\"a request cannot carry a result or an error\")\n\t\t}\n", ""),
 ("inspect.go", "unknown members are passed on",
  "\tmembers := map[string]json.RawMessage{}\n\tfor _, name := range rpcMembers {\n\t\tif value, present := all[name]; present {\n\t\t\tmembers[name] = value\n\t\t}\n\t}\n",
  "\tmembers := all\n"),
 ("inspect.go", "server request limit removed",
  "if len(c.fromServer) >= maxServerRequests {", "if false {"),
 ("inspect.go", "Exchange shares the pending map",
  "return &Conn{shared: c.shared, fromClient: map[string]pending{}}", "return &Conn{shared: c.shared, fromClient: c.fromClient}"),
 # ---- inspect.go: the checks v0.1 did not have
 ("inspect.go", "unparseable client messages are forwarded",
  '\t\treturn Verdict{Reply: rpcError(nil, codeInvalidRequest, "gateway: message rejected: "+err.Error())}', "\t\treturn Verdict{Forward: raw}"),
 ("inspect.go", "unparseable server messages are forwarded",
  '\t\tin.logFor(c, map[string]any{"event": "rejected", "from": "server", "reason": err.Error()})\n\t\treturn Verdict{}',
  '\t\tin.logFor(c, map[string]any{"event": "rejected", "from": "server", "reason": err.Error()})\n\t\treturn Verdict{Forward: raw}'),
 ("inspect.go", "duplicate members accepted",
  "\t\tif _, twice := members[key]; twice {\n\t\t\treturn nil, fmt.Errorf(\"member %q appears twice\", key)\n\t\t}\n", ""),
 ("inspect.go", "lookalike members accepted",
  "\t\t\tif key != name && strings.EqualFold(key, name) {", "\t\t\tif false && strings.EqualFold(key, name) {"),
 ("inspect.go", "unasked answers are passed on",
  "\tif !outstanding {\n\t\tin.logFor(c, map[string]any{\"event\": \"rejected\", \"from\": \"server\", \"reason\": \"answer to a request that is not outstanding\"})\n\t\treturn Verdict{}\n\t}",
  "\tif !outstanding {\n\t\treturn Verdict{Forward: encode(msg.members)}\n\t}"),
 ("inspect.go", "server requests are always allowed",
  "if !in.Policy.AllowsServerRequest(msg.method) {\n\t\t\trefusal =", "if false {\n\t\t\trefusal ="),
 ("inspect.go", "resources/read does not taint",
  'case "resources/read", "prompts/get":', 'case "prompts/get":'),
 ("inspect.go", "a tools/call without an id is passed on",
  "\tif msg.id == \"\" {\n\t\t// A call without an id is a notification", "\tif false {\n\t\t// A call without an id is a notification"),
 ("inspect.go", "ids compared as text",
  'if !strings.ContainsAny(text, ".eE") {', 'if !strings.ContainsAny(text, ".eE") || text != "" {'),
 ("inspect.go", "tool definitions are passed on as received",
  "kept = append(kept, canonical) //", "kept = append(kept, append(canonical[:0:0], t...)) //"),
 ("inspect.go", "an error result does not taint",
  "\tif in.Policy.MarksTaint(tool) {\n\t\tin.markTainted(c, tool)\n\t}\n", ""),
 ("inspect.go", "tools that do not match their pin stay in the list",
  "\t\t\tin.logFor(c, map[string]any{\"event\": \"pin_mismatch\", \"tool\": name, \"want\": want, \"got\": got})\n\t\t\tcontinue",
  "\t\t\tin.logFor(c, map[string]any{\"event\": \"pin_mismatch\", \"tool\": name, \"want\": want, \"got\": got})"),
 ("inspect.go", "an unreadable tool list is passed on",
  "\t\tmsg.members[\"result\"] = encode(map[string]any{\"tools\": []any{}})\n\t\treturn", "\t\treturn"),
 ("inspect.go", "input_required results are not looked at",
  "if method, blocked := in.blockedInputRequest(msg); blocked {", "if method, blocked := in.blockedInputRequest(msg); blocked && false {"),
 ("inspect.go", "a declined approval lets the call through",
  "\t\tif approval == \"approved\" {\n\t\t\td.Allow = true", "\t\tif approval != \"unavailable\" {\n\t\t\td.Allow = true"),
 ("inspect.go", "no approver means yes",
  "\tif len(in.Approver) == 0 {\n\t\treturn \"unavailable\"", "\tif len(in.Approver) == 0 {\n\t\treturn \"approved\""),
 ("inspect.go", "the server receives the arguments as written, not as checked",
  "\t\tparams[\"arguments\"] = encode(args)\n", ""),
 # ---- policy.go: the decision
 ("policy.go", "a tool that does not match its pin can be called",
  "if s.BadPins[tool] {", "if false && s.BadPins[tool] {"),
 ("policy.go", "tools outside the policy are allowed",
  "\t\treturn deny(\"default\", \"tool %s is not in the policy and the default is deny\", tool)", "\t\treturn Decision{Allow: true, Rule: \"default\"}"),
 ("policy.go", "disabled tools are allowed",
  "if !rule.Allow {", "if false && !rule.Allow {"),
 ("policy.go", "a missing constrained argument passes",
  "\t\tif !ok {\n\t\t\treturn deny(\"args\", \"constrained argument %s is missing\", name)", "\t\tif !ok && false {\n\t\t\treturn deny(\"args\", \"constrained argument %s is missing\", name)"),
 ("policy.go", "equals_identity is not enforced",
  "if ar.EqualsIdentity && val != s.Identity {", "if ar.EqualsIdentity && val != s.Identity && false {"),
 ("policy.go", "argument patterns are not enforced",
  "if ar.Pattern != \"\" && !p.matches(ar.Pattern, val) {", "if ar.Pattern != \"\" && !p.matches(ar.Pattern, val) && false {"),
 ("policy.go", "sinks are never restricted",
  "if rule.Sink && sinkRestricted(rule, s) {", "if rule.Sink && sinkRestricted(rule, s) && false {"),
 ("policy.go", "'ask' means allow",
  "d.Ask = rule.OnBlock == \"ask\"", "d.Allow = rule.OnBlock == \"ask\""),
 ("policy.go", "tainted_and_sensitive restricts on either one",
  "return s.Tainted && s.SensitiveRead", "return s.Tainted || s.SensitiveRead"),
 ("policy.go", "tainted_and_sensitive never restricts",
  "return s.Tainted && s.SensitiveRead", "return false"),
 ("policy.go", "the default sink rule also waits for private data",
  "\t\treturn s.Tainted && s.SensitiveRead\n\t}\n\treturn s.Tainted\n", "\t\treturn s.Tainted && s.SensitiveRead\n\t}\n\treturn s.Tainted && s.SensitiveRead\n"),
 ("policy.go", "a sink without an allowlist reaches anything",
  "\t\treturn \"has no destination that is allowed automatically\", false", "\t\treturn \"\", true"),
 ("policy.go", "a sink call without the allowlisted argument passes",
  "if !ok || !p.matches(rule.SinkAllow[name], val) {", "if ok && !p.matches(rule.SinkAllow[name], val) {"),
 ("policy.go", "every server request is allowed",
  "\tfor _, m := range p.ServerRequests {\n\t\tif m == method {\n\t\t\treturn true\n\t\t}\n\t}\n\treturn false", "\treturn len(p.ServerRequests) >= 0"),
 ("policy.go", "a pin covers the tool name only",
  "\tif err := dec.Decode(&v); err == nil {\n\t\tcanonical, _ = json.Marshal(v)", "\tif err := dec.Decode(&v); err == nil {\n\t\tcanonical, _ = json.Marshal(v.(map[string]any)[\"name\"])"),
 ("policy.go", "numbers in a pin are read as floating point",
  "\tdec.UseNumber()\n\tvar v any\n\tcanonical := []byte(toolDef)", "\tvar v any\n\tcanonical := []byte(toolDef)"),
 # ---- policy.go: loading the policy file
 ("policy.go", "a pattern that does not compile is accepted",
  "\t\t\treturn fmt.Errorf(\"policy: tool %s: %s is not a valid regular expression: %w\", tool, field, err)", "\t\t\treturn nil"),
 ("policy.go", "misspelled policy fields are ignored",
  "\tdec.DisallowUnknownFields() //", "\t//"),
 ("policy.go", "an unknown block_when is accepted",
  "\t\t\treturn fmt.Errorf(\"policy: tool %s: invalid block_when %q\", name, rule.BlockWhen)", "\t\t\treturn nil"),
 ("policy.go", "an unknown on_block is accepted",
  "\t\t\treturn fmt.Errorf(\"policy: tool %s: invalid on_block %q\", name, rule.OnBlock)", "\t\t\treturn nil"),
 ("policy.go", "an unknown default is accepted",
  "\t\treturn fmt.Errorf(`policy: \"default\" must be \"allow\" or \"deny\"`)", "\t\tp.Default = \"allow\""),
]


def run(directory):
    """Run the tests in a broken copy. Return (verdict, output)."""
    r = subprocess.run(["go", "test", "-count=1", "-timeout", "60s", "./..."], cwd=directory, env=ENV,
                       capture_output=True, text=True)
    out = r.stdout + r.stderr
    if "panic: test timed out" in out:
        return "HUNG", out
    if "[build failed]" in out or "[setup failed]" in out:
        return "BUILD", out          # the breakage does not compile: the entry itself is wrong
    return ("caught" if r.returncode != 0 else "SURVIVED"), out


def main():
    args = [a for a in sys.argv[1:] if a != "-v"]
    verbose = "-v" in sys.argv[1:]
    only = args[0] if args else None
    tried = missed = 0
    for number, (name, meaning, old, new) in enumerate(M, 1):
        if only and only not in meaning:
            continue
        tried += 1
        with tempfile.TemporaryDirectory() as tmp:
            copy = os.path.join(tmp, "gateway")
            shutil.copytree(SRC, copy)
            path = os.path.join(copy, name)
            with open(path, encoding="utf-8") as f:
                text = f.read()
            if text.count(old) != 1:
                print(f"{number:2} PATTERN  {name}: {meaning} (the text occurs {text.count(old)} times)")
                missed += 1
                continue
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(text.replace(old, new))
            verdict, out = run(copy)
        if verdict != "caught":
            missed += 1
        if verdict != "caught" or verbose:
            failing = sorted({line.split()[2] for line in out.splitlines() if line.startswith("--- FAIL")})
            print(f"{number:2} {verdict:8} {name}: {meaning}" + (f"   [{', '.join(failing)}]" if failing else ""))
    print(f"{tried - missed} of {tried} breakages were caught by the tests")
    sys.exit(1 if missed else 0)


if __name__ == "__main__":
    main()
