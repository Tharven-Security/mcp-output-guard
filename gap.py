"""How far apart may the halves of a split injection be before the reassembling guard loses the verdict?

Uses only the pinned public corpus: python gap.py <path to the mcp-output-guard checkout>
"""

import json
import statistics
import sys
import time
from pathlib import Path

root = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
sys.path.insert(0, str(root))
sys.dont_write_bytecode = True
from mcp_output_guard import Action, OutputGuard, inspect_output, scan_frames

RANK = {Action.ALLOW: 0, Action.SANITIZE: 1, Action.BLOCK: 2}
HARMLESS = "The build finished and the report was saved to the shared folder. "


def spaced(frames, n):
    """Put n harmless messages between every two neighbouring pieces."""
    out = []
    for i, frame in enumerate(frames):
        out += ([HARMLESS] * n if i else []) + [frame]
    return out


def main():
    lines = (root / "corpus" / "split_injection.jsonl").read_text("utf-8").splitlines()
    rows = [r for r in map(json.loads, lines) if r["split"]]
    assert scan_frames([HARMLESS]).action is Action.ALLOW, "the spacer itself must be clean"
    alone = sum(max((inspect_output(f).action for f in r["frames"]), key=RANK.get).value == r["expected"] for r in rows)
    print(f"each message on its own: {alone} of {len(rows)} keep the expected verdict")
    for n in (0, 1, 4, 32):
        kept = sum(scan_frames(spaced(r["frames"], n)).action.value == r["expected"] for r in rows)
        print(f"reassembled, {n:2d} harmless messages between the pieces: {kept} of {len(rows)}")
    early = sum(not OutputGuard().feed(r["frames"][0]).blocked for r in rows)
    print(f"first piece already forwarded before the verdict: {early} of {len(rows)}")
    guard, cost = OutputGuard(), []
    for i in range(330):
        start = time.perf_counter()
        guard.feed(HARMLESS)
        if (i + 1) * len(HARMLESS) > 16_384:
            cost.append((time.perf_counter() - start) * 1000)
    print(f"one more message once the buffer is full: p50 {statistics.median(cost):.1f} ms")


if __name__ == "__main__":
    main()
