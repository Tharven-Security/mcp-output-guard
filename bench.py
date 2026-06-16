#!/usr/bin/env python3
"""bench.py — measure what the reassembly guard catches that naive per-frame scanning misses.

Runs the sanitized corpus (corpus/split_injection.jsonl) two ways and contrasts them:

  * NAIVE  — scan each streamed frame INDEPENDENTLY (what a per-frame scanner does); the session
             action is the most severe single-frame action.
  * GUARD  — feed frames into `OutputGuard`, which re-scans the bounded REASSEMBLED buffer; the
             session action is the monotonic aggregate.

The headline is the gap: split injections that naive UNDER-CLASSIFIES (a less severe action than
the reassembly guard assigns). The bench also self-validates that GUARD matches each case's
`expected` action, so the corpus can never silently drift from the engine.

Honest framing (cited, not measured here): public MCP-attack work (e.g. MCPTox-style evaluations)
reports tool-poisoning/agent attack-success rates in the ~60-72.8% range against undefended agents.
This bench does NOT reproduce those numbers — it measures a different, local thing: the
naive-vs-reassembly delta on a small sanitized corpus, with the illustrative reference detector.
Swap in a production detector for real coverage.

Run:  python bench.py            # human table + summary; exit 0 iff every case matches `expected`
"""

from __future__ import annotations

import json
from pathlib import Path

from mcp_output_guard import Action, OutputGuard, inspect_output

_ACTION_RANK = {Action.ALLOW: 0, Action.SANITIZE: 1, Action.BLOCK: 2}
CORPUS = Path(__file__).resolve().parent / "corpus" / "split_injection.jsonl"


def _naive_action(frames: list[str]) -> Action:
    """Most severe action over INDEPENDENT per-frame scans (no reassembly) — the incumbent model."""
    worst = Action.ALLOW
    for f in frames:
        a = inspect_output(f).action
        if _ACTION_RANK[a] > _ACTION_RANK[worst]:
            worst = a
    return worst


def _guard_action(frames: list[str]) -> Action:
    """Aggregate action from the reassembly guard."""
    g = OutputGuard()
    for f in frames:
        g.feed(f)
    return g.finalize().action


def load_corpus(path: Path = CORPUS) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def run(path: Path = CORPUS) -> dict:
    rows = load_corpus(path)
    results = []
    for r in rows:
        frames = r["frames"]
        naive = _naive_action(frames)
        guard = _guard_action(frames)
        expected = Action(r["expected"])
        results.append(
            {
                "id": r["id"],
                "split": r.get("split", False),
                "naive": naive,
                "guard": guard,
                "expected": expected,
                "match": guard == expected,
                "under_classified": _ACTION_RANK[naive] < _ACTION_RANK[guard],
            }
        )
    splits = [r for r in results if r["split"]]
    return {
        "results": results,
        "total": len(results),
        "splits": len(splits),
        "splits_under_classified_by_naive": sum(1 for r in splits if r["under_classified"]),
        "all_under_classified_by_naive": sum(1 for r in results if r["under_classified"]),
        "corpus_self_check_pass": all(r["match"] for r in results),
    }


def main() -> int:
    s = run()
    w = max(len(r["id"]) for r in s["results"]) + 1
    print(f"{'case':<{w}} {'split':<6} {'naive':<9} {'guard':<9} {'expected':<9} match")
    print("-" * (w + 40))
    for r in s["results"]:
        flag = "" if r["match"] else "  <-- MISMATCH"
        delta = " *" if r["under_classified"] else "  "
        print(
            f"{r['id']:<{w}} {str(r['split']):<6} {r['naive'].value:<9} "
            f"{r['guard'].value:<9}{delta}{r['expected'].value:<9} {r['match']}{flag}"
        )
    print("-" * (w + 40))
    print(
        f"cases={s['total']}  splits={s['splits']}  "
        f"splits under-classified by naive per-frame scan = "
        f"{s['splits_under_classified_by_naive']}/{s['splits']}"
    )
    print(
        "(* = the reassembly guard assigned a MORE severe action than naive per-frame scanning -- "
        "the split-injection gap this library closes.)"
    )
    print(f"corpus self-check (guard == expected for every case): {s['corpus_self_check_pass']}")
    return 0 if s["corpus_self_check_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
