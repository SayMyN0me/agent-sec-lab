package main

// main.go: the command line and the stdio transport.
//
//	without the gateway:  agent (MCP client) <--stdio--> MCP server
//	with the gateway:     agent (MCP client) <--stdio--> gateway <--stdio--> MCP server
//
// The agent starts the gateway instead of the server and passes the server's
// own command line after "--". Over stdio an MCP message is one line of JSON,
// so the gateway reads lines from both sides and hands each one to the
// Inspector (inspect.go), which decides what happens to it.

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
)

// maxMessageBytes is the largest message the gateway handles. A longer line is
// dropped instead of being read into memory. It is a variable so that a test
// can lower it.
var maxMessageBytes = 16 << 20

// lineWriter writes whole lines to one side. Both directions can write to the
// same side (a blocked call is answered from the client's side of the gateway,
// a normal result comes from the server's side), so writes take a lock.
type lineWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lineWriter) writeLine(line []byte) {
	if line == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.w.Write(line)
	l.w.Write([]byte{'\n'})
}

// readLines calls handle for every non-empty line of r until r ends. A line
// longer than maxMessageBytes is skipped and reported through oversized.
func readLines(r io.Reader, handle func([]byte), oversized func()) {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		var line []byte
		tooLong := false
		var err error
		for {
			var chunk []byte
			chunk, err = br.ReadSlice('\n')
			if !tooLong {
				line = append(line, chunk...)
				if len(line) > maxMessageBytes {
					tooLong, line = true, nil
				}
			}
			if !errors.Is(err, bufio.ErrBufferFull) {
				break
			}
		}
		if tooLong {
			oversized()
		} else if text := strings.TrimSpace(string(line)); text != "" {
			handle([]byte(text))
		}
		if err != nil {
			return
		}
	}
}

// printPins acts as an MCP client just long enough to ask the server for its
// tool list, and prints the fingerprint of every tool. Run it once, when the
// server is known to be in a trusted state, and copy the output into "pins"
// in the policy file.
func printPins(stdin io.Writer, stdout io.Reader) error {
	send := func(v any) {
		b, _ := json.Marshal(v)
		stdin.Write(append(b, '\n'))
	}
	reader := bufio.NewReader(stdout)
	waitFor := func(id string) (map[string]json.RawMessage, error) {
		for {
			line, err := reader.ReadBytes('\n')
			if err != nil {
				return nil, err
			}
			if msg, err := parseMessage(line); err == nil && msg.method == "" && msg.id == id {
				return msg.members, nil
			}
		}
	}

	send(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{
		"protocolVersion": "2024-11-05", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "gateway-pin", "version": "0"},
	}})
	if _, err := waitFor("n:1"); err != nil {
		return err
	}
	send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	send(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	answer, err := waitFor("n:2")
	if err != nil {
		return err
	}
	var result struct {
		Tools []json.RawMessage `json:"tools"`
	}
	if err := json.Unmarshal(answer["result"], &result); err != nil {
		return err
	}
	pins := map[string]string{}
	for _, t := range result.Tools {
		if name, ok := toolName(t); ok {
			pins[name] = PinOf(t)
		}
	}
	out, _ := json.MarshalIndent(pins, "", "  ")
	fmt.Println(string(out))
	return nil
}

// listFlag is a flag that may be given several times; the values are collected in order.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, " ") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	policyPath := flag.String("policy", "policy.json", "path of the policy file")
	auditPath := flag.String("audit", "", "path of the audit log (JSON lines); empty means no log")
	identity := flag.String("identity", "", "identity of the user this session belongs to")
	pinMode := flag.Bool("print-pins", false, "print the fingerprint of each tool of the server, then exit")
	var approver listFlag
	flag.Var(&approver, "approver", "command that asks a human to approve a call; repeat the flag for each argument, e.g. -approver python -approver approve.py")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: gateway [options] -- <command that starts the MCP server>")
		flag.PrintDefaults()
	}
	flag.Parse()
	upstream := flag.Args()
	if len(upstream) == 0 {
		flag.Usage()
		os.Exit(2)
	}

	// Load the policy first. With a broken policy nothing is started at all.
	var policy *Policy
	if !*pinMode {
		var err error
		if policy, err = LoadPolicy(*policyPath); err != nil {
			fatal(err)
		}
	}

	server := exec.Command(upstream[0], upstream[1:]...)
	server.Stderr = os.Stderr
	serverIn, err := server.StdinPipe()
	if err != nil {
		fatal(err)
	}
	serverOut, err := server.StdoutPipe()
	if err != nil {
		fatal(err)
	}
	if err := server.Start(); err != nil {
		fatal(fmt.Errorf("cannot start the MCP server: %w", err))
	}

	if *pinMode {
		err := printPins(serverIn, serverOut)
		serverIn.Close()
		server.Wait()
		if err != nil {
			fatal(err)
		}
		return
	}

	inspector := &Inspector{Policy: policy, Approver: approver}
	if *auditPath != "" {
		f, err := os.OpenFile(*auditPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			fatal(err)
		}
		defer f.Close()
		inspector.Audit = f
	}
	conn := NewConn(*identity) // one gateway process serves one session
	toClient := &lineWriter{w: os.Stdout}
	toServer := &lineWriter{w: serverIn}
	oversized := func(from string) func() {
		return func() {
			inspector.log(map[string]any{"event": "rejected", "from": from, "reason": "message larger than the limit"})
		}
	}

	serverDone := make(chan struct{})
	go func() { // server -> agent
		readLines(serverOut, func(line []byte) {
			v := inspector.FromServer(conn, line)
			toClient.writeLine(v.Forward)
			toServer.writeLine(v.Reply)
		}, oversized("server"))
		close(serverDone)
	}()
	go func() { // agent -> server
		readLines(os.Stdin, func(line []byte) {
			v := inspector.FromClient(conn, line)
			toServer.writeLine(v.Forward)
			toClient.writeLine(v.Reply)
		}, oversized("client"))
		serverIn.Close() // the agent is gone: tell the server to stop
	}()

	// The session ends when the server's output ends, either because the agent
	// left and the server stopped, or because the server stopped on its own.
	// Exiting then lets the agent see the end of the stream instead of waiting.
	<-serverDone
	server.Wait()
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "gateway:", err)
	os.Exit(1)
}
