"""Batch triage: one ``run_triage.py`` process per sample, a bounded number at a time.

A crash, a hang or bad output affects only its own sample. Results are reported as they finish.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

from engine import ROOT
from engine.analysis import final_verdict

RUNNER = ROOT / "run_triage.py"
DEFAULT_TIMEOUT = 3600.0


def default_workers() -> int:
    """Half the processors (Ghidra uses more than one core each), 1 to 2."""
    return max(1, min(2, (os.cpu_count() or 1) // 2 or 1))


def collect(inputs: Iterable[str], recursive: bool = False) -> List[Path]:
    """Files from files, folders and ``@list.txt`` files (one path per line). Links are not followed."""
    found: List[Path] = []
    for text in inputs:
        if text.startswith("@"):
            lines = Path(text[1:]).read_text(encoding="utf-8-sig").splitlines()
            found += [Path(line.strip().strip('"')) for line in lines if line.strip() and not line.lstrip().startswith("#")]
            continue
        path = Path(text)
        if path.is_dir():
            found += sorted(item for item in (path.rglob("*") if recursive else path.iterdir()) if item.is_file() and not item.is_symlink())
        else:
            found.append(path)
    return list(dict.fromkeys(found))


def _read(path: Path) -> Dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}


def run_tree(command: Sequence[str], timeout: float) -> "subprocess.CompletedProcess[str]":
    """``subprocess.run`` whose timeout ends the whole process tree it started: a Ghidra export left running would
    keep the case project locked."""
    process = subprocess.Popen(list(command), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, encoding="utf-8", errors="replace")
    try:
        out, err = process.communicate(timeout=timeout)
    except BaseException:   # timeout, or Ctrl+C
        if os.name == "nt":
            subprocess.run([os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "taskkill.exe"),
                            "/T", "/F", "/PID", str(process.pid)], capture_output=True, timeout=30)
        process.kill()
        process.communicate()
        raise
    return subprocess.CompletedProcess(list(command), process.returncode, out, err)


def run_one(sample: Path, timeout: float = DEFAULT_TIMEOUT, extra: Sequence[str] = (), runner: Path = RUNNER) -> Dict[str, Any]:
    started = time.monotonic()
    result: Dict[str, Any] = {"sample": str(sample)}
    try:
        done = run_tree([sys.executable, "-I", str(runner), str(sample)] + list(extra), timeout)
    except subprocess.TimeoutExpired:
        result["error"] = "timed out after {0:g} s".format(timeout)
    except OSError as exc:
        result["error"] = "could not start: {0}".format(exc)
    else:
        for line in reversed(done.stdout.splitlines()):
            try:
                value = json.loads(line)
            except ValueError:
                continue
            if isinstance(value, dict) and "sample" in value:
                result.update(value)
                break
        else:
            tail = (done.stderr or done.stdout).strip().splitlines()
            result["error"] = "exit {0}: {1}".format(done.returncode, tail[-1][:300] if tail else "no output")
    case = result.get("case")
    if case and not result.get("error"):
        verdict = _read(Path(case) / "verdict.json")
        fields = final_verdict.finalize(verdict, _read(Path(case) / "facts.json"))
        result.update({key: fields[key] for key in ("final", "reason", "next_step", "warnings", "needs_review")})
    result["seconds"] = round(time.monotonic() - started, 1)
    return result


def run(samples: Sequence[Path], workers: Optional[int] = None, timeout: float = DEFAULT_TIMEOUT, extra: Sequence[str] = (),
        on_result: Callable[[Dict[str, Any]], None] = lambda _item: None, runner: Path = RUNNER) -> List[Dict[str, Any]]:
    """Results in input order; ``on_result`` is called for each as soon as it finishes."""
    output: List[Optional[Dict[str, Any]]] = [None] * len(samples)
    with ThreadPoolExecutor(max_workers=max(1, workers or default_workers())) as pool:
        jobs = {pool.submit(run_one, sample, timeout, extra, runner): index for index, sample in enumerate(samples)}
        for job in as_completed(jobs):
            index = jobs[job]
            try:
                output[index] = job.result()
            except Exception as exc:   # one sample never stops the batch
                output[index] = {"sample": str(samples[index]), "error": "{0}: {1}".format(type(exc).__name__, exc)}
            on_result(output[index])
    return [item for item in output if item is not None]


def write_summary(results: Sequence[Dict[str, Any]], folder: Path) -> Dict[str, Any]:
    folder.mkdir(parents=True, exist_ok=True)
    counts: Dict[str, int] = {}
    for item in results:
        key = "ERROR" if item.get("error") else str(item.get("final") or "?")
        counts[key] = counts.get(key, 0) + 1
    stamp = time.strftime("%Y%m%d-%H%M%S")
    data = {"finished": time.strftime("%Y-%m-%d %H:%M:%S"), "counts": counts, "results": list(results)}
    path = folder / "batch-{0}.json".format(stamp)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    from engine.report.writer import render_md

    rows = [(Path(item["sample"]).name, item.get("final") or "ERROR", item.get("subtype"), "{0}%".format(item["confidence"]) if
             item.get("confidence") is not None else "", item.get("error") or item.get("reason"),
             "yes" if item.get("needs_review") else "", item.get("seconds")) for item in results]
    text = render_md("MALNEX_Agent batch {0}".format(stamp), [
        ("Counts", [("list", ["{0}: {1}".format(key, value) for key, value in sorted(counts.items())])]),
        ("Results", [("table", (("Sample", "Final", "Type", "Confidence", "Reason", "Review", "Seconds"), rows))])])
    path.with_suffix(".md").write_text(text, encoding="utf-8")
    return {"json": str(path), "md": str(path.with_suffix(".md")), "counts": counts}