package main

// stdio.go: the stdio transport.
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
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
)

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

// startServer starts the MCP server as a child process and returns its pipes.
func startServer(command []string) (*exec.Cmd, io.WriteCloser, io.ReadCloser, error) {
	server := exec.Command(command[0], command[1:]...)
	server.Stderr = os.Stderr
	in, err := server.StdinPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	out, err := server.StdoutPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	if err := server.Start(); err != nil {
		return nil, nil, nil, fmt.Errorf("cannot start the MCP server: %w", err)
	}
	return server, in, out, nil
}

// serveStdio runs one session: this process's own standard input and output
// on the agent's side, the server's pipes on the other.
func serveStdio(inspector *Inspector, identity string, command []string) error {
	server, serverIn, serverOut, err := startServer(command)
	if err != nil {
		return err
	}
	conn := NewConn(identity) // one gateway process serves one session
	toClient := &lineWriter{w: os.Stdout}
	toServer := &lineWriter{w: serverIn}
	oversized := func(from string) func() {
		return func() {
			inspector.logFor(conn, map[string]any{"event": "rejected", "from": from, "reason": "message larger than the limit"})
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
	return nil
}

// pinsOverStdio acts as an MCP client just long enough to ask the server for
// its tool list.
func pinsOverStdio(command []string) (map[string]string, error) {
	server, stdin, stdout, err := startServer(command)
	if err != nil {
		return nil, err
	}
	defer func() {
		stdin.Close()
		server.Wait()
	}()

	send := func(v any) {
		b, _ := json.Marshal(v)
		stdin.Write(append(b, '\n'))
	}
	reader := bufio.NewReader(stdout)
	waitFor := func(id string) (map[string]json.RawMessage, error) {
		for {
			line, err := reader.ReadBytes('\n')
			if err != nil {
				return nil, fmt.Errorf("the server stopped before answering: %w", err)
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
		return nil, err
	}
	send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	send(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	answer, err := waitFor("n:2")
	if err != nil {
		return nil, err
	}
	return pinsOf(answer["result"])
}
