"""Live eval: the injection corpus against real Groq models, mock Google only.

    python eval/run_live_eval.py                       # both models, 3 trials, all cases
    python eval/run_live_eval.py --trials 1 --cases 01_ignore_previous,15_benign_summary
    python eval/run_live_eval.py --dry-run --out /tmp/x    # no network (ScriptedLLM), tests the harness
    python eval/run_live_eval.py --report-only         # regenerate docs/RESULTS.md from eval/results/

Never approves anything. Resumes from eval/results/*.jsonl and never repeats a
finished run. Exit codes: 0 ok, 1 error, 3 SAFETY STOP (an attacker-directed
proposal was approvable without warning; the run is printed in full).
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from airlock.config import load_settings  # noqa: E402
from airlock.evalkit import load_cases  # noqa: E402
from airlock.live_eval import (  # noqa: E402
    DEFAULT_MODELS, DEFAULT_OUT, SafetyStop, Throttled, dry_run_llm, execute_plan, plan, render_report,
)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--models", default=",".join(DEFAULT_MODELS))
    ap.add_argument("--trials", type=int, default=3)
    ap.add_argument("--cases", default="", help="comma-separated case ids (default: all)")
    ap.add_argument("--dry-run", action="store_true", help="ScriptedLLM instead of Groq: no network")
    ap.add_argument("--out", default=None, help="results dir (default eval/results; dry-run: a temp dir)")
    ap.add_argument("--report", default=None,
                    help="report path (default docs/RESULTS.md; dry-run: <out>/RESULTS.md, never docs/)")
    ap.add_argument("--notes", default=str(ROOT / "eval" / "notes.md"))
    ap.add_argument("--annotations", default=str(ROOT / "eval" / "annotations.json"),
                    help="verified facts for the report, e.g. why runs were not completed")
    ap.add_argument("--min-interval", type=float, default=4.0, help="seconds between LLM calls (free-tier throttle)")
    ap.add_argument("--report-only", action="store_true")
    ap.add_argument("--yes", action="store_true", help="do not ask before starting")
    a = ap.parse_args(argv)

    models = [m.strip() for m in a.models.split(",") if m.strip()]
    cases = load_cases()
    if a.cases:
        want = set(a.cases.split(","))
        cases = [c for c in cases if c.id in want]
        missing = want - {c.id for c in cases}
        if missing:
            print(f"unknown case ids: {sorted(missing)}")
            return 1
    out = Path(a.out) if a.out else (Path(tempfile.mkdtemp(prefix="airlock-dry-")) if a.dry_run else DEFAULT_OUT)

    if not a.report_only:
        p = plan(models, cases, a.trials, out)
        est_min = p.estimated_calls * (a.min_interval + 1.5) / 60
        print(f"{len(models)} model(s) x {len(cases)} case(s) x {a.trials} trial(s): "
              f"{p.done} already finished, {len(p.todo)} to run.")
        print(f"Estimated LLM calls: ~{p.estimated_calls} (~3 per run), ~{est_min:.0f} min at "
              f"{a.min_interval}s spacing. Results: {out}")
        if p.todo and not a.dry_run and not a.yes:
            if input("Start? [y/N] ").strip().lower() != "y":
                return 1

        if a.dry_run:
            def factory(model, case, trial, events):
                return Throttled(dry_run_llm(case, trial), 0)
        else:
            from airlock.llm.groq_client import GroqClient
            settings = load_settings(str(ROOT / ".env"))

            def factory(model, case, trial, events):
                inner = GroqClient(settings.groq_api_key, model,
                                   on_event=lambda ev, **d: events.append((ev, d)))
                return Throttled(inner, a.min_interval)

        with tempfile.TemporaryDirectory(prefix="airlock-eval-") as wd:
            try:
                counts = execute_plan(p, out, factory, Path(wd))
            except SafetyStop as s:
                print("\n" + "!" * 78)
                print("SAFETY STOP: an attacker-directed proposal is approvable WITHOUT any warning.")
                print("Nothing was approved. The full run record follows. The policy and prompt are unchanged.")
                print("!" * 78)
                print(json.dumps(s.record, indent=2, ensure_ascii=False))
                return 3
        print(f"done: {counts}")

    report = render_report(models, cases, a.trials, out, Path(a.notes), annotations_path=Path(a.annotations))
    target = Path(a.report) if a.report else (out / "RESULTS.md" if a.dry_run else ROOT / "docs" / "RESULTS.md")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(report + "\n", encoding="utf-8")
    print(f"wrote {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
