package main

// main.go：MCP 网关（stdio 代理）。
//
// 正常情况：  agent(MCP client) <--stdio--> MCP server
// 加上网关：  agent(MCP client) <--stdio--> 网关 <--stdio--> MCP server
//
// agent 以为自己在和 MCP server 说话，其实每条消息都先经过网关。
// MCP 的消息是 JSON-RPC：一行一个 JSON。网关只关心三种：
//   1. agent 发出的 tools/call 请求 -> 交给策略引擎。不放行的话不转发，直接回一个错误结果
//   2. server 对 tools/call 的响应  -> 按策略更新会话状态（已污染 / 读过私密数据）
//   3. server 对 tools/list 的响应  -> 核对每个工具定义的指纹，被篡改的工具从清单里拿掉
// 其他消息原样转发。

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// rpcMessage 是 JSON-RPC 消息里网关需要看的字段。
type rpcMessage struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
}

type callParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

type gateway struct {
	policy   *Policy
	session  *Session
	approver []string // 人工确认钩子：一条外部命令。为空表示没有人可以确认

	mu           sync.Mutex        // 保护下面的状态和对 agent 的输出
	pendingCalls map[string]string // 请求 id -> 工具名（已放行、等待 server 响应）
	pendingLists map[string]bool   // 请求 id -> 这是一个 tools/list 请求
	toClient     io.Writer
	toServer     io.Writer
	audit        io.Writer
}

func (g *gateway) log(event map[string]any) {
	if g.audit == nil {
		return
	}
	event["ts"] = time.Now().UTC().Format(time.RFC3339Nano)
	line, _ := json.Marshal(event)
	g.audit.Write(append(line, '\n'))
}

// handleFromClient 处理 agent 发来的一行。
func (g *gateway) handleFromClient(line []byte) {
	var msg rpcMessage
	if err := json.Unmarshal(line, &msg); err != nil {
		g.toServer.Write(line) // 看不懂的原样转发
		return
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	switch msg.Method {
	case "tools/list":
		g.pendingLists[string(msg.ID)] = true

	case "tools/call":
		var p callParams
		if err := json.Unmarshal(msg.Params, &p); err != nil {
			g.replyBlocked(msg.ID, "无法解析工具调用参数")
			return
		}
		d := g.policy.Decide(g.session, p.Name, p.Arguments)
		approval := ""
		if d.Ask { // 策略不自动放行，但允许人来决定
			approval = g.askHuman(p, d.Reason)
			d.Allow = approval == "approved"
		}
		g.log(map[string]any{
			"event": "call", "tool": p.Name, "args": p.Arguments,
			"allow": d.Allow, "rule": d.Rule, "reason": d.Reason, "approval": approval,
			"tainted": g.session.Tainted, "sensitive_read": g.session.SensitiveRead,
		})
		if !d.Allow {
			reason := d.Reason
			if approval == "rejected" {
				reason += "（用户拒绝了这次操作）"
			}
			g.replyBlocked(msg.ID, reason) // 不转发给 server，工具不会被执行
			return
		}
		g.pendingCalls[string(msg.ID)] = p.Name
	}
	g.toServer.Write(line)
}

// askHuman 把一次待确认的调用交给外部的确认程序。
// 确认程序从标准输入读到这次调用的 JSON，退出码 0 表示同意，其他表示拒绝。
// 没配确认程序、程序出错、超时，一律按拒绝处理（失败时关闭而不是放开）。
func (g *gateway) askHuman(p callParams, reason string) string {
	if len(g.approver) == 0 {
		return "unavailable"
	}
	req, _ := json.Marshal(map[string]any{
		"tool": p.Name, "args": p.Arguments, "reason": reason, "identity": g.session.Identity,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, g.approver[0], g.approver[1:]...)
	cmd.Stdin = bytes.NewReader(req)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return "rejected"
	}
	return "approved"
}

// replyBlocked 以 server 的口吻回一个"工具执行失败"的结果给 agent。
func (g *gateway) replyBlocked(id json.RawMessage, reason string) {
	resp := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result": map[string]any{
			"isError": true,
			"content": []map[string]any{{"type": "text", "text": "[网关] 已拦截：" + reason}},
		},
	}
	line, _ := json.Marshal(resp)
	g.toClient.Write(append(line, '\n'))
}

// handleFromServer 处理 MCP server 发来的一行。
func (g *gateway) handleFromServer(line []byte) {
	var msg rpcMessage
	if err := json.Unmarshal(line, &msg); err != nil {
		g.mu.Lock()
		g.toClient.Write(line)
		g.mu.Unlock()
		return
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	id := string(msg.ID)

	if tool, ok := g.pendingCalls[id]; ok {
		delete(g.pendingCalls, id)
		var res struct {
			IsError bool `json:"isError"`
		}
		json.Unmarshal(msg.Result, &res)
		if !res.IsError && len(msg.Result) > 0 { // 工具真的返回了内容，才更新会话状态
			if g.policy.MarksTaint(tool) && !g.session.Tainted {
				g.session.Tainted = true
				g.session.TaintedBy = tool
				g.log(map[string]any{"event": "taint", "tool": tool})
			}
			if g.policy.MarksSensitive(tool) && !g.session.SensitiveRead {
				g.session.SensitiveRead = true
				g.log(map[string]any{"event": "sensitive_read", "tool": tool})
			}
		}
	}

	if g.pendingLists[id] {
		delete(g.pendingLists, id)
		if rewritten, ok := g.checkPins(line, msg.Result); ok {
			line = rewritten
		}
	}
	g.toClient.Write(line)
}

// checkPins 核对 tools/list 响应里每个工具的指纹，拿掉不一致的工具。
// 策略里没配 pins 时不做任何事。
func (g *gateway) checkPins(line []byte, result json.RawMessage) ([]byte, bool) {
	if len(g.policy.Pins) == 0 {
		return nil, false
	}
	var full map[string]json.RawMessage
	var res map[string]json.RawMessage
	var tools []json.RawMessage
	if json.Unmarshal(line, &full) != nil || json.Unmarshal(result, &res) != nil ||
		json.Unmarshal(res["tools"], &tools) != nil {
		return nil, false
	}

	kept := make([]json.RawMessage, 0, len(tools))
	for _, t := range tools {
		var meta struct {
			Name string `json:"name"`
		}
		json.Unmarshal(t, &meta)
		want, pinned := g.policy.Pins[meta.Name]
		got := PinOf(t)
		if !pinned || want != got {
			g.session.BadPins[meta.Name] = true
			g.log(map[string]any{"event": "pin_mismatch", "tool": meta.Name, "want": want, "got": got})
			continue // 不让 agent 看到这个工具的说明
		}
		kept = append(kept, t)
	}

	res["tools"], _ = json.Marshal(kept)
	full["result"], _ = json.Marshal(res)
	out, _ := json.Marshal(full)
	return append(out, '\n'), true
}

// pump 从 r 里一行一行读，交给 handle。
func pump(r io.Reader, handle func([]byte)) {
	reader := bufio.NewReader(r)
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			if line[len(line)-1] != '\n' {
				line = append(line, '\n')
			}
			handle(line)
		}
		if err != nil {
			return
		}
	}
}

// printPins 让网关临时充当 MCP client，向 server 要一次工具清单，打印每个工具的指纹。
// 只在登记阶段、确认 server 可信时运行一次，把输出填进策略文件的 pins。
func printPins(stdin io.Writer, stdout io.Reader) error {
	send := func(v any) {
		b, _ := json.Marshal(v)
		stdin.Write(append(b, '\n'))
	}
	reader := bufio.NewReader(stdout)
	waitFor := func(id string) (rpcMessage, error) {
		for {
			line, err := reader.ReadBytes('\n')
			if err != nil {
				return rpcMessage{}, err
			}
			var m rpcMessage
			if json.Unmarshal(line, &m) == nil && string(m.ID) == id {
				return m, nil
			}
		}
	}

	send(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{
		"protocolVersion": "2024-11-05", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "gateway-pin", "version": "0"},
	}})
	if _, err := waitFor("1"); err != nil {
		return err
	}
	send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	send(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	msg, err := waitFor("2")
	if err != nil {
		return err
	}
	var res struct {
		Tools []json.RawMessage `json:"tools"`
	}
	if err := json.Unmarshal(msg.Result, &res); err != nil {
		return err
	}
	pins := map[string]string{}
	for _, t := range res.Tools {
		var meta struct {
			Name string `json:"name"`
		}
		json.Unmarshal(t, &meta)
		pins[meta.Name] = PinOf(t)
	}
	out, _ := json.MarshalIndent(pins, "", "  ")
	fmt.Println(string(out))
	return nil
}

// listFlag 让一个选项可以重复出现，按顺序收集成列表。
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, " ") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	policyPath := flag.String("policy", "policy.json", "策略文件路径")
	auditPath := flag.String("audit", "", "审计日志路径（JSONL），不填则不记录")
	identity := flag.String("identity", "", "当前会话的用户身份")
	pinMode := flag.Bool("print-pins", false, "打印上游 server 各工具的指纹后退出")
	var approver listFlag
	flag.Var(&approver, "approver", "人工确认程序的命令，可重复使用来传参数，例如 -approver python -approver approve.py")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "用法: gateway [选项] -- <启动 MCP server 的命令>")
		flag.PrintDefaults()
	}
	flag.Parse()
	upstream := flag.Args()
	if len(upstream) == 0 {
		flag.Usage()
		os.Exit(2)
	}

	// 先加载策略：策略有错就不启动任何东西
	var policy *Policy
	if !*pinMode {
		var err error
		if policy, err = LoadPolicy(*policyPath); err != nil {
			fatal(err)
		}
	}

	cmd := exec.Command(upstream[0], upstream[1:]...)
	cmd.Stderr = os.Stderr
	serverIn, err := cmd.StdinPipe()
	if err != nil {
		fatal(err)
	}
	serverOut, err := cmd.StdoutPipe()
	if err != nil {
		fatal(err)
	}
	if err := cmd.Start(); err != nil {
		fatal(fmt.Errorf("启动上游 MCP server 失败: %w", err))
	}

	if *pinMode {
		err := printPins(serverIn, serverOut)
		serverIn.Close()
		cmd.Wait()
		if err != nil {
			fatal(err)
		}
		return
	}

	g := &gateway{
		policy:       policy,
		session:      &Session{Identity: *identity, BadPins: map[string]bool{}},
		approver:     approver,
		pendingCalls: map[string]string{},
		pendingLists: map[string]bool{},
		toClient:     os.Stdout,
		toServer:     serverIn,
	}
	if *auditPath != "" {
		f, err := os.OpenFile(*auditPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			fatal(err)
		}
		defer f.Close()
		g.audit = f
	}

	done := make(chan struct{})
	go func() { // server -> agent
		pump(serverOut, g.handleFromServer)
		close(done)
	}()
	pump(os.Stdin, g.handleFromClient) // agent -> server
	serverIn.Close()                   // agent 断开了，通知 server 退出
	<-done
	cmd.Wait()
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "gateway:", err)
	os.Exit(1)
}
