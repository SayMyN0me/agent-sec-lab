package main

// main.go: the command line.
//
// The gateway sits between an agent (an MCP client) and an MCP server, and it
// can do so on either of MCP's two transports:
//
//	stdio  gateway [options] -- <command that starts the MCP server>
//	       The agent starts the gateway instead of the server.          (stdio.go)
//	HTTP   gateway [options] -listen <address> -upstream <URL of the MCP server>
//	       The agent connects to the gateway instead of the server.     (http.go)
//
// Either way every message goes through the Inspector (inspect.go), which asks
// the policy (policy.go) what to do with it.

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
)

// maxMessageBytes is the largest message the gateway handles. A longer one is
// dropped instead of being read into memory. It is a variable so that a test
// can lower it.
var maxMessageBytes = 16 << 20

// listFlag is a flag that may be given several times; the values are collected in order.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, " ") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	policyPath := flag.String("policy", "policy.json", "path of the policy file")
	auditPath := flag.String("audit", "", "path of the audit log (JSON lines); empty means no log")
	identity := flag.String("identity", "", "identity of the user the sessions belong to")
	pinMode := flag.Bool("print-pins", false, "print the fingerprint of each tool of the server, then exit")
	listen := flag.String("listen", "", "HTTP: address to listen on, for example 127.0.0.1:8650")
	upstreamURL := flag.String("upstream", "", "HTTP: URL of the MCP server's endpoint, for example http://127.0.0.1:8000/mcp")
	var approver, origins listFlag
	flag.Var(&approver, "approver", "command that asks a human to approve a call; repeat the flag for each argument, e.g. -approver python -approver approve.py")
	flag.Var(&origins, "allow-origin", "HTTP: a browser origin that may call the gateway, e.g. http://localhost:3000; repeatable; default none")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: gateway [options] -- <command that starts the MCP server>")
		fmt.Fprintln(os.Stderr, "       gateway [options] -listen <address> -upstream <URL of the MCP server>")
		flag.PrintDefaults()
	}
	flag.Parse()
	command := flag.Args()

	overHTTP := *upstreamURL != ""
	switch {
	case overHTTP && len(command) > 0:
		fatal(errors.New("give either -upstream or a server command after --, not both"))
	case overHTTP && *listen == "" && !*pinMode:
		fatal(errors.New("-upstream needs -listen"))
	case !overHTTP && *listen != "":
		fatal(errors.New("-listen needs -upstream"))
	case !overHTTP && len(command) == 0:
		flag.Usage()
		os.Exit(2)
	}

	if *pinMode {
		var pins map[string]string
		var err error
		if overHTTP {
			pins, err = pinsOverHTTP(*upstreamURL)
		} else {
			pins, err = pinsOverStdio(command)
		}
		if err != nil {
			fatal(err)
		}
		out, _ := json.MarshalIndent(pins, "", "  ")
		fmt.Println(string(out))
		return
	}

	// Load the policy first. With a broken policy nothing is started at all.
	policy, err := LoadPolicy(*policyPath)
	if err != nil {
		fatal(err)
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

	if overHTTP {
		err = serveHTTP(inspector, *identity, *listen, *upstreamURL, origins)
	} else {
		err = serveStdio(inspector, *identity, command)
	}
	if err != nil {
		fatal(err)
	}
}

// pinsOf reads the tool list out of a tools/list result and returns the
// fingerprint of every tool. Run -print-pins once, when the server is known to
// be in a trusted state, and copy the output into "pins" in the policy file.
func pinsOf(result json.RawMessage) (map[string]string, error) {
	var list struct {
		Tools []json.RawMessage `json:"tools"`
	}
	if err := json.Unmarshal(result, &list); err != nil {
		return nil, fmt.Errorf("the server's tool list is not readable: %w", err)
	}
	pins := map[string]string{}
	for _, t := range list.Tools {
		if name, ok := toolName(t); ok {
			pins[name] = PinOf(t)
		}
	}
	return pins, nil
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "gateway:", err)
	os.Exit(1)
}
