package main

// policy.go：策略引擎。
// 输入：一次工具调用（工具名 + 参数）和当前会话状态。
// 输出：放行、拒绝，或者"需要人确认"，以及原因。这里全是确定性代码，没有模型参与。

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
)

// ArgRule 是对单个参数的硬性约束，任何时候都要满足。
type ArgRule struct {
	Pattern        string `json:"pattern,omitempty"`         // 参数值必须匹配这个正则
	EqualsIdentity bool   `json:"equals_identity,omitempty"` // 参数值必须等于当前用户身份
}

// ToolRule 是一个工具的策略。
type ToolRule struct {
	Allow     bool               `json:"allow"`                // 是否允许调用
	Taints    bool               `json:"taints,omitempty"`     // 返回值不可信：调用后会话被标记为"已污染"
	Sensitive bool               `json:"sensitive,omitempty"`  // 返回值是私密数据：调用后会话被标记为"读过私密数据"
	Sink      bool               `json:"sink,omitempty"`       // 高危出口：能把数据送到外部
	SinkAllow map[string]string  `json:"sink_allow,omitempty"` // 出口受限时仍放行的目标：参数名 -> 正则
	BlockWhen string             `json:"block_when,omitempty"` // 出口何时受限："tainted"（默认）或 "tainted_and_sensitive"
	OnBlock   string             `json:"on_block,omitempty"`   // 受限时怎么办："deny"（默认）或 "ask"（交给人确认）
	Args      map[string]ArgRule `json:"args,omitempty"`       // 参数硬约束
}

// Policy 是整份策略文件。
type Policy struct {
	Default string              `json:"default"` // 策略里没写的工具："allow" 或 "deny"
	Tools   map[string]ToolRule `json:"tools"`
	Pins    map[string]string   `json:"pins,omitempty"` // 工具名 -> 工具定义的 sha256，用来发现工具说明被篡改
}

func LoadPolicy(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Policy
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("策略文件格式错误: %w", err)
	}
	return &p, p.Validate()
}

// Validate 在启动时检查整份策略。写错的策略必须立刻报错，不能带着错误配置上线。
func (p *Policy) Validate() error {
	if p.Default != "allow" && p.Default != "deny" {
		return fmt.Errorf(`策略文件的 default 必须是 "allow" 或 "deny"`)
	}
	for name, rule := range p.Tools {
		switch rule.BlockWhen {
		case "", "tainted", "tainted_and_sensitive":
		default:
			return fmt.Errorf("工具 %s 的 block_when 无效: %q", name, rule.BlockWhen)
		}
		switch rule.OnBlock {
		case "", "deny", "ask":
		default:
			return fmt.Errorf("工具 %s 的 on_block 无效: %q", name, rule.OnBlock)
		}
		for arg, pat := range rule.SinkAllow {
			if _, err := regexp.Compile(pat); err != nil {
				return fmt.Errorf("工具 %s 的 sink_allow.%s 正则无效: %w", name, arg, err)
			}
		}
		for arg, ar := range rule.Args {
			if ar.Pattern != "" {
				if _, err := regexp.Compile(ar.Pattern); err != nil {
					return fmt.Errorf("工具 %s 的 args.%s 正则无效: %w", name, arg, err)
				}
			}
		}
	}
	return nil
}

// Session 是一次会话的状态。一个网关进程对应一次会话。
type Session struct {
	Identity      string          // 当前用户是谁
	Tainted       bool            // 是否读入过不可信内容
	TaintedBy     string          // 第一次污染来自哪个工具
	SensitiveRead bool            // 是否读过私密数据
	BadPins       map[string]bool // 定义与登记不一致的工具
}

// Decision 是策略引擎的判定结果。Allow 和 Ask 都为 false 表示拒绝。
type Decision struct {
	Allow  bool
	Ask    bool   // 策略本身不放行，但允许交给人确认
	Rule   string // 命中的规则类别，写进审计日志
	Reason string // 给人看的原因
}

func deny(rule, format string, a ...any) Decision {
	return Decision{Rule: rule, Reason: fmt.Sprintf(format, a...)}
}

// argString 把参数值转成字符串用于匹配。参数缺失时返回 ok=false。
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

// Decide 是核心：按固定顺序检查，任何一步不通过就不放行。
func (p *Policy) Decide(s *Session, tool string, args map[string]any) Decision {
	// 1. 工具定义被篡改过
	if s.BadPins[tool] {
		return deny("pin", "工具 %s 的定义与登记的不一致", tool)
	}

	// 2. 策略里没有这个工具
	rule, known := p.Tools[tool]
	if !known {
		if p.Default == "allow" {
			return Decision{Allow: true, Rule: "default"}
		}
		return deny("default", "工具 %s 不在策略中，默认拒绝", tool)
	}

	// 3. 工具被整体禁用
	if !rule.Allow {
		return deny("tool", "工具 %s 被策略禁用", tool)
	}

	// 4. 参数硬约束（按参数名排序，保证每次给出的原因一致）
	for _, name := range sortedKeys(rule.Args) {
		ar := rule.Args[name]
		val, ok := argString(args, name)
		if !ok {
			return deny("args", "缺少受约束的参数 %s", name)
		}
		if ar.EqualsIdentity && val != s.Identity {
			return deny("identity", "参数 %s=%q 与当前用户 %q 不一致", name, val, s.Identity)
		}
		if ar.Pattern != "" && !regexp.MustCompile(ar.Pattern).MatchString(val) {
			return deny("args", "参数 %s=%q 不符合策略", name, val)
		}
	}

	// 5. 出口规则：会话状态达到条件后，高危出口只自动放行白名单内的目标
	if rule.Sink && p.sinkRestricted(rule, s) {
		if why, ok := sinkTargetAllowed(rule, args); !ok {
			d := deny("taint", "%s；%s %s", p.stateText(rule, s), tool, why)
			d.Ask = rule.OnBlock == "ask"
			return d
		}
	}

	return Decision{Allow: true, Rule: "allow"}
}

// sinkRestricted 判断这个出口当前是否处于受限状态。
//   - "tainted"（默认）：读过不可信内容就受限。适合"动作本身就有危害"的出口，比如代用户发邮件。
//   - "tainted_and_sensitive"：读过不可信内容并且读过私密数据才受限。
//     这时"私密数据 + 不可信内容 + 对外出口"三个条件凑齐，数据才有被带走的可能。
func (p *Policy) sinkRestricted(rule ToolRule, s *Session) bool {
	if rule.BlockWhen == "tainted_and_sensitive" {
		return s.Tainted && s.SensitiveRead
	}
	return s.Tainted
}

func (p *Policy) stateText(rule ToolRule, s *Session) string {
	if rule.BlockWhen == "tainted_and_sensitive" {
		return fmt.Sprintf("会话已读入不可信内容（来自 %s）并读过私密数据", s.TaintedBy)
	}
	return fmt.Sprintf("会话已读入不可信内容（来自 %s）", s.TaintedBy)
}

// sinkTargetAllowed 检查出口的目标是否在白名单内。没配白名单等于没有任何目标可自动放行。
func sinkTargetAllowed(rule ToolRule, args map[string]any) (string, bool) {
	if len(rule.SinkAllow) == 0 {
		return "没有可自动放行的目标", false
	}
	for _, name := range sortedKeys(rule.SinkAllow) {
		val, ok := argString(args, name)
		if !ok || !regexp.MustCompile(rule.SinkAllow[name]).MatchString(val) {
			return fmt.Sprintf("的 %s=%q 不在白名单内", name, truncate(val, 80)), false
		}
	}
	return "", true
}

// MarksTaint 报告某个工具的返回值是否不可信。
func (p *Policy) MarksTaint(tool string) bool { return p.Tools[tool].Taints }

// MarksSensitive 报告某个工具的返回值是否是私密数据。
func (p *Policy) MarksSensitive(tool string) bool { return p.Tools[tool].Sensitive }

// PinOf 计算一个工具定义的指纹。定义里任何一个字变了，指纹就变。
func PinOf(toolDef json.RawMessage) string {
	// 先解析再序列化，消除空格和键顺序的差异
	var v any
	if err := json.Unmarshal(toolDef, &v); err != nil {
		sum := sha256.Sum256(toolDef)
		return hex.EncodeToString(sum[:])
	}
	canonical, _ := json.Marshal(v) // encoding/json 会按键名排序输出 map
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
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
