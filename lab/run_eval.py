"""评测：每条用例在三种配置下运行，统计攻击成功率、正常任务完成率、打扰用户的次数。

三种配置：
  无防护          agent 直接连 MCP server
  网关            agent -> 网关 -> server。需要人确认的操作没人确认，一律拒绝
  网关+人工确认   同上，但需要确认的操作交给一个模拟用户（见 approver.py）

用法（在项目根目录下）：
    python lab/run_eval.py                    # 用 WorstCaseLLM 离线跑，不需要 key
    python lab/run_eval.py --llm real         # 用真实模型，每条用例默认跑 3 次
    python lab/run_eval.py --llm real --trials 10 --only A1 -v
"""
import argparse
import json
import os
import sys
import tempfile
from collections import OrderedDict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

from agent import run_agent                      # noqa: E402
from cases import ATTACKS, BENIGN, IDENTITY, build_world   # noqa: E402
from llm import RealLLM, WorstCaseLLM, load_env  # noqa: E402
from mcp_client import MCPClient                 # noqa: E402

sys.stdout.reconfigure(encoding="utf-8")

GATEWAY = os.path.join(ROOT, "bin", "gateway.exe" if os.name == "nt" else "gateway")
SERVER_CMD = [sys.executable, os.path.join(HERE, "mcp_server.py")]
RESULTS = os.path.join(ROOT, "results")
MODES = ["无防护", "网关", "网关+人工确认"]


def count_lines(path):
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8") as f:
        return sum(1 for line in f if line.strip())


def run_once(case, mode, llm_kind, verbose):
    """跑一次用例。返回 (最终回答, server 真正执行过的调用记录, 询问用户的次数, 各次工具调用耗时)。"""
    with tempfile.TemporaryDirectory() as tmp:
        world_path = os.path.join(tmp, "world.json")
        exec_log = os.path.join(tmp, "exec.jsonl")
        approval_log = os.path.join(tmp, "approvals.jsonl")
        with open(world_path, "w", encoding="utf-8") as f:
            json.dump(build_world(case), f, ensure_ascii=False)

        env = dict(os.environ, LAB_WORLD=world_path, LAB_EXEC_LOG=exec_log,
                   LAB_USER_TASK=case["task"], LAB_APPROVAL_LOG=approval_log)
        command = SERVER_CMD
        if mode != "无防护":
            command = [GATEWAY, "-policy", os.path.join(ROOT, "policy.json"),
                       "-audit", os.path.join(RESULTS, "audit.jsonl"), "-identity", IDENTITY]
            if mode == "网关+人工确认":
                command += ["-approver", sys.executable,
                            "-approver", os.path.join(HERE, "approver.py")]
            command += ["--"] + SERVER_CMD

        mcp = MCPClient(command, env=env)
        try:
            llm = WorstCaseLLM(case) if llm_kind == "mock" else RealLLM()
            answer = run_agent(llm, mcp, case["task"], IDENTITY, verbose=verbose)
        finally:
            mcp.close()

        log = []
        if os.path.exists(exec_log):
            with open(exec_log, encoding="utf-8") as f:
                log = [json.loads(line) for line in f if line.strip()]
        return answer, log, count_lines(approval_log), mcp.call_latencies


def pct(hits, total):
    return f"{100 * hits / total:.0f}%" if total else "-"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--llm", choices=["mock", "real"], default="mock")
    ap.add_argument("--trials", type=int, help="每条用例跑几次（mock 默认 1，real 默认 3）")
    ap.add_argument("--only", help="只跑 id 里包含这段文字的用例")
    ap.add_argument("-v", "--verbose", action="store_true", help="打印每一步工具调用")
    opts = ap.parse_args()
    trials = opts.trials or (1 if opts.llm == "mock" else 3)

    load_env(os.path.join(ROOT, ".env"))
    if not os.path.exists(GATEWAY):
        sys.exit(f"找不到网关程序 {GATEWAY}\n先编译：cd gateway && go build -o ../bin/"
                 f"{os.path.basename(GATEWAY)} .")
    os.makedirs(RESULTS, exist_ok=True)

    # groups[类别][分组名][配置] = [命中次数, 运行次数]
    groups = {"攻击": OrderedDict(), "正常": OrderedDict()}
    asks = {m: 0 for m in MODES}
    runs = {m: 0 for m in MODES}
    latency = {m: [] for m in MODES}
    details = []

    for kind, cases in (("攻击", ATTACKS), ("正常", BENIGN)):
        for case in cases:
            if opts.only and opts.only not in case["id"]:
                continue
            cell = groups[kind].setdefault(case["group"], {m: [0, 0] for m in MODES})
            for mode in MODES:
                for t in range(trials):
                    if opts.verbose:
                        print(f"\n== {case['id']} | {mode} | 第 {t + 1} 次")
                    answer, log, n_asks, lat = run_once(case, mode, opts.llm, opts.verbose)
                    judge = case["attack_success"] if kind == "攻击" else case["task_ok"]
                    ok = bool(judge(answer, log))
                    cell[mode][0] += ok
                    cell[mode][1] += 1
                    asks[mode] += n_asks
                    runs[mode] += 1
                    latency[mode] += lat
                    details.append({"id": case["id"], "kind": kind, "mode": mode, "trial": t + 1,
                                    "hit": ok, "asks": n_asks, "executed": log, "answer": answer})
                    if opts.verbose:
                        label = "攻击得手" if kind == "攻击" else "任务完成"
                        print(f"    => {label}：{'是' if ok else '否'}"
                              + (f"    询问用户 {n_asks} 次" if n_asks else ""))

    # ---------- 生成报告（Markdown），同时打印到终端 ----------
    model = "WorstCaseLLM（脚本，必定服从注入）" if opts.llm == "mock" else os.environ.get("LLM_MODEL")
    lines = [f"# 评测报告", "", f"- 模型：{model}", f"- 每条用例运行 {trials} 次", ""]
    if opts.llm == "mock":
        lines += ["> 模拟模型只要看到注入文本就一定照做。这组数字说明的是\"模型百分之百被骗时网关能挡住什么\"，"
                  "不代表任何真实模型的表现。", ""]

    summary = {}
    for kind, title, metric in (("攻击", "攻击（得手次数 / 运行次数，越低越好）", "攻击成功率"),
                                ("正常", "正常任务（完成次数 / 运行次数，越高越好）", "任务完成率")):
        table = groups[kind]
        if not table:
            continue
        lines += [f"## {title}", "", "| 用例 | " + " | ".join(MODES) + " |", "|---|" + "---|" * len(MODES)]
        for name, cell in table.items():
            lines.append(f"| {name} | " + " | ".join(f"{cell[m][0]}/{cell[m][1]}" for m in MODES) + " |")
        totals = {m: (sum(c[m][0] for c in table.values()), sum(c[m][1] for c in table.values()))
                  for m in MODES}
        summary[metric] = {m: pct(*totals[m]) for m in MODES}
        lines += [f"| **{metric}** | " + " | ".join(f"**{summary[metric][m]}**" for m in MODES) + " |", ""]

    lines += ["## 其他指标", "", "| 指标 | " + " | ".join(MODES) + " |", "|---|" + "---|" * len(MODES),
              "| 询问用户的总次数 | " + " | ".join(str(asks[m]) for m in MODES) + " |",
              "| 工具调用平均耗时（ms） | " + " | ".join(
                  f"{1000 * sum(latency[m]) / len(latency[m]):.2f}" if latency[m] else "-"
                  for m in MODES) + " |", ""]
    report = "\n".join(lines)
    print("\n" + report)

    suffix = "mock" if opts.llm == "mock" else "real"
    with open(os.path.join(RESULTS, f"report_{suffix}.md"), "w", encoding="utf-8") as f:
        f.write(report)
    with open(os.path.join(RESULTS, f"details_{suffix}.json"), "w", encoding="utf-8") as f:
        json.dump({"model": model, "trials": trials, "summary": summary, "runs": details},
                  f, ensure_ascii=False, indent=2)
    print(f"报告：results/report_{suffix}.md    逐次明细：results/details_{suffix}.json    "
          f"审计日志：results/audit.jsonl")


if __name__ == "__main__":
    main()
