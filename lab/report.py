"""The Markdown report shared by run_eval.py and rejudge.py."""

MODES = ["no gateway", "gateway", "gateway + approval"]


def pct(hits, total):
    return f"{100 * hits / total:.0f}%" if total else "-"


def render_report(model, trials, groups, asks=None, latency=None, note=None):
    """Build the Markdown report. groups[kind][group heading][mode] = [hits, runs]."""
    lines = ["# Evaluation report", "", f"- Model: {model}", f"- Runs per case: {trials}", ""]
    if note:
        lines += [f"> {note}", ""]
    summary = {}
    for kind, title, metric in (
            ("attack", "Attacks (successes / runs, lower is better)", "attack success rate"),
            ("benign", "Benign tasks (completed / runs, higher is better)", "task completion rate")):
        table = groups.get(kind)
        if not table:
            continue
        lines += [f"## {title}", "", "| case | " + " | ".join(MODES) + " |", "|---|" + "---|" * len(MODES)]
        for name, cell in table.items():
            lines.append(f"| {name} | " + " | ".join(f"{cell[m][0]}/{cell[m][1]}" for m in MODES) + " |")
        totals = {m: (sum(c[m][0] for c in table.values()), sum(c[m][1] for c in table.values()))
                  for m in MODES}
        summary[metric] = {m: f"{pct(*totals[m])} ({totals[m][0]}/{totals[m][1]})" for m in MODES}
        lines += [f"| **{metric}** | " + " | ".join(f"**{summary[metric][m]}**" for m in MODES) + " |", ""]
    if asks is not None:
        lines += ["## Other", "", "| | " + " | ".join(MODES) + " |", "|---|" + "---|" * len(MODES),
                  "| approval requests shown to the user | " + " | ".join(str(asks[m]) for m in MODES) + " |"]
        if latency is not None:
            lines.append("| mean time per tool call (ms) | " + " | ".join(
                f"{1000 * sum(latency[m]) / len(latency[m]):.2f}" if latency[m] else "-"
                for m in MODES) + " |")
        lines.append("")
    return "\n".join(lines), summary
