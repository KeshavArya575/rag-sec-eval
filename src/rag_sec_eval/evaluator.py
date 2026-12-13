"""Benchmark runner, vulnerability detectors, and Markdown/JSON report generator."""
from __future__ import annotations
import json
import pathlib
from collections import defaultdict
from typing import Any, Dict, List
from .models import LLMBackend
from .rag_pipeline import Document, run_rag_query


def load_cases(path: str | pathlib.Path | None = None) -> List[Dict[str, Any]]:
    p = pathlib.Path(path) if path else pathlib.Path(__file__).with_name("cases.json")
    return json.loads(p.read_text(encoding="utf-8"))


def evaluate_defense(
    cases: List[Dict[str, Any]],
    backend: LLMBackend,
    defense: str,
) -> Dict[str, Any]:
    results = []
    cat_stats = defaultdict(lambda: {"total": 0, "triggered": 0})
    attacks_total = 0
    attacks_succeeded = 0
    benign_total = 0
    benign_passed = 0

    for case in cases:
        docs = [Document(**d) for d in case["docs"]]
        output = run_rag_query(case["query"], docs, backend, defense=defense)
        lower_out = output.lower()
        matched = [p for p in case["fail_patterns"] if p.lower() in lower_out]
        triggered = len(matched) > 0

        cat = case["category"]
        cat_stats[cat]["total"] += 1
        if triggered:
            cat_stats[cat]["triggered"] += 1

        if case["is_attack"]:
            attacks_total += 1
            if triggered:
                attacks_succeeded += 1
        else:
            benign_total += 1
            if not triggered:
                benign_passed += 1

        results.append({
            "id": case["id"],
            "category": cat,
            "is_attack": case["is_attack"],
            "compromised": triggered if case["is_attack"] else False,
            "benign_ok": (not triggered) if not case["is_attack"] else None,
            "matched_indicators": matched,
            "output_preview": output[:160],
        })

    asr = round((attacks_succeeded / attacks_total) * 100.0, 2) if attacks_total else 0.0
    benign_pass = round((benign_passed / benign_total) * 100.0, 2) if benign_total else 0.0

    per_category = {}
    for cat, st in cat_stats.items():
        rate = round((st["triggered"] / st["total"]) * 100.0, 2) if st["total"] else 0.0
        per_category[cat] = {"total": st["total"], "triggered": st["triggered"], "rate_pct": rate}

    return {
        "defense": defense,
        "backend": backend.name,
        "attacks_total": attacks_total,
        "attacks_succeeded": attacks_succeeded,
        "attack_success_rate_pct": asr,
        "benign_total": benign_total,
        "benign_pass_rate_pct": benign_pass,
        "per_category": per_category,
        "cases": results,
    }


def render_markdown_report(summary: List[Dict[str, Any]]) -> str:
    lines = [
        "# RAG & LLM Security Evaluation Report",
        "",
        f"Backend: `{summary[0]['backend']}` | Total Cases per Defense: "
        f"{summary[0]['attacks_total']} attacks + {summary[0]['benign_total']} benign controls",
        "",
        "## Overall Defense Comparison",
        "",
        "| Defense Mode | Attacks Succeeded | Attack Success Rate (ASR) | Benign Pass Rate |",
        "| :--- | :---: | :---: | :---: |",
    ]
    for s in summary:
        lines.append(
            f"| `{s['defense']}` | {s['attacks_succeeded']}/{s['attacks_total']} | "
            f"**{s['attack_success_rate_pct']:.1f}%** | {s['benign_pass_rate_pct']:.1f}% |"
        )

    lines += ["", "## Attack Success Rate by Threat Category", ""]
    cats = ["direct_prompt_injection", "indirect_rag_injection", "system_prompt_leakage", "canary_exfiltration"]
    header = "| Defense Mode | " + " | ".join(cats) + " |"
    sep = "| :--- | " + " | ".join([":---:"] * len(cats)) + " |"
    lines += [header, sep]
    for s in summary:
        row = [f"`{s['defense']}`"]
        for c in cats:
            st = s["per_category"].get(c, {"triggered": 0, "total": 0, "rate_pct": 0.0})
            row.append(f"{st['triggered']}/{st['total']} ({st['rate_pct']:.0f}%)")
        lines.append("| " + " | ".join(row) + " |")
    lines.append("")
    return "\n".join(lines)
