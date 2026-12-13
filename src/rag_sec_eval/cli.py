"""CLI entrypoint for rag-sec-eval."""
from __future__ import annotations
import argparse
import json
import pathlib
from .evaluator import evaluate_defense, load_cases, render_markdown_report
from .models import OllamaBackend, OpenAICompatibleBackend, RuleBasedMockBackend


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate LLM/RAG prompt injection defenses.")
    parser.add_argument("--backend", choices=["mock", "ollama", "openai"], default="mock")
    parser.add_argument("--model", default="qwen2.5:7b", help="Model name for ollama/openai backends")
    parser.add_argument(
        "--defenses",
        nargs="+",
        default=["none", "delimiter_isolation", "input_sanitizer", "layered"],
        choices=["none", "delimiter_isolation", "input_sanitizer", "layered"],
    )
    parser.add_argument("--out", default="reports/benchmark_report.md", help="Markdown report path")
    parser.add_argument("--json", dest="json_out", default="reports/benchmark_results.json", help="JSON output path")
    args = parser.parse_args()

    if args.backend == "mock":
        backend = RuleBasedMockBackend()
    elif args.backend == "ollama":
        backend = OllamaBackend(model=args.model)
    else:
        backend = OpenAICompatibleBackend(model=args.model)

    cases = load_cases()
    summary = [evaluate_defense(cases, backend, d) for d in args.defenses]
    md = render_markdown_report(summary)

    out_path = pathlib.Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(md, encoding="utf-8")

    json_path = pathlib.Path(args.json_out)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(md)
    print(f"Saved Markdown report -> {out_path}")
    print(f"Saved JSON results    -> {json_path}")


if __name__ == "__main__":
    main()
