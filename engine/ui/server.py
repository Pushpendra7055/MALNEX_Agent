"""malnex ui: a local browser front end for the static triage. Nothing is executed.

Only 127.0.0.1 listens, and every request must carry the session token the launcher opened the browser with
(cookie or header) plus a Host header naming this server. Samples are triaged by ``engine.batch.run_one``: one
``run_triage.py`` process each, at most ``workers`` at a time, exactly as ``malnex batch`` does.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import webbrowser
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, unquote, urlparse

from engine import ROOT, __version__, batch
from engine.analysis import final_verdict

HERE = Path(__file__).resolve().parent
CASES = ROOT / "cases"
# The page is read from disk on every load, the server's code only at start: after an update the new page could talk to
# an old server. API_LEVEL tells the page which server it has; _CODE notices engine code changed after the start.
API_LEVEL = 3


def _code_stamp() -> float:
    return max((path.stat().st_mtime for path in (ROOT / "engine").rglob("*.py")), default=0.0)


_CODE = _code_stamp()
INBOX = ROOT / "inbox"
REPORTS = ROOT / "reports"
MAX_UPLOAD = 1024 * 1024 * 1024          # 1 GiB per file
CASE_FILES = {"report.html": "text/html", "report.md": "text/plain", "triage.md": "text/plain", "ioc.csv": "text/plain",
              "ioc.json": "application/json", "verdict.json": "application/json", "facts.json": "application/json"}
_SHA = re.compile(r"^[0-9a-f]{64}$")
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._ -]+")
_FIELDS = ("final", "classification", "subtype", "confidence", "score", "reason", "next_step", "warnings", "needs_review",
           "family", "justification", "functionality")


def _read(path: Path) -> Dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


_IN_CASE = re.compile(r"[\\/]cases[\\/]([0-9a-f]{64})[\\/]", re.I)


def _parent_of(case: Path, original: str) -> str:
    """The case this one was recovered from (an unpacked image, a layer, a dropped PE), or "" for a submitted sample."""
    match = _IN_CASE.search(original)
    sha = match.group(1).lower() if match else ""
    return sha if sha and sha != case.name and (CASES / sha / "verdict.json").is_file() else ""


def case_summary(case: Path) -> Optional[Dict[str, Any]]:
    """The finished verdict of one case folder (``None`` when it has none yet)."""
    verdict = _read(case / "verdict.json")
    if not verdict:
        return None
    facts = _read(case / "facts.json")
    fields = final_verdict.finalize(verdict, facts)
    hashes = facts.get("hashes") or {}
    original = str(facts.get("original_path") or "")
    return {"sha256": case.name, "name": Path(original.replace("\\", "/")).name if original else case.name[:16],
            "original_path": original, "md5": hashes.get("md5", ""), "size": hashes.get("size"),
            "parent": _parent_of(case, original),
            # packed and waiting for its unpack (the stub was not analysed): the UI shows PACKED and the unpack button
            "pending_unpack": facts.get("route") == "packed-pending",
            "kind": facts.get("kind") or facts.get("route") or "",
            # the packer the triage found and what became of its unpack (Actions: Emulated unpack)
            "packer": str((verdict.get("static_unpack") or {}).get("packer") or ""),
            "unpack_status": str((verdict.get("static_unpack") or {}).get("status") or ""),
            "unpack_method": str((verdict.get("static_unpack") or {}).get("method") or ""),
            "children": [{"sha256": item.get("sha256"), "classification": item.get("classification"),
                          "subtype": item.get("subtype"), "via": item.get("via")} for item in verdict.get("children") or []],
            "files": [name for name in CASE_FILES if (case / name).is_file()],
            "modified": round((case / "verdict.json").stat().st_mtime),
            **{key: fields.get(key, verdict.get(key)) for key in _FIELDS}}


def _text(path: Path, limit: int = 2 * 1024 * 1024) -> str:
    try:
        return path.read_bytes()[:limit].decode("utf-8", "replace")
    except OSError:
        return ""


def pending_approvals(library: "Library") -> List[Dict[str, Any]]:
    """What the AI asked the analyst to allow (emulated unpack, mal_unpack, activating a learned recipe): one toast each."""
    out: List[Dict[str, Any]] = []
    for path in sorted(CASES.glob("*/approvals.json")) if CASES.is_dir() else []:
        try:
            items = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        name = str((library.get(path.parent.name) or {}).get("name") or path.parent.name[:16])
        out += [dict(item, sha256=path.parent.name, name=name) for item in items if isinstance(item, dict)]
    return out


def case_detail(sha: str) -> Dict[str, Any]:
    """The tabs of one case: triage text, YARA drafts with their check, indicators. All of it is sample-derived data."""
    case = CASES / sha
    rules = [{"name": item.name, "text": _text(item)} for item in sorted((case / "yara").glob("*.yar"))] if (case / "yara").is_dir() else []
    check = _read(case / "yara" / "yara.json")
    iocs = _read(case / "ioc.json").get("indicators") or []
    verdict = _read(case / "verdict.json")
    ai = {"runs": (_read(case / "ai.json").get("runs") or [])[-10:],
          "findings": verdict.get("ai_findings") or [], "rationale": verdict.get("model_rationale") or "",
          "local": verdict.get("local_verdict") or {}, "raised": verdict.get("ai_raised") is True,
          "refined": verdict.get("ai_refined") is True}
    report = case / "report.md"
    stale = report.is_file() and (case / "ai.json").is_file() and (case / "ai.json").stat().st_mtime > report.stat().st_mtime
    covered = verdict.get("yara") if isinstance(verdict.get("yara"), dict) and verdict["yara"].get("status") == "covered" else None
    return {"sha256": sha, "triage": _text(case / "triage.md"), "report_md": _text(report), "report_stale": stale, "ai": ai,
            "yara_covered": covered,
            "yara": rules, "yara_check": check, "iocs": [item for item in iocs if isinstance(item, dict)][:2000]}


def _remove_tree(path: Path) -> None:
    """rmtree that also removes read-only files (the case copy of a sample is read-only)."""
    import shutil
    import stat

    def retry(function: Any, target: str, _info: Any) -> None:
        os.chmod(target, stat.S_IWRITE)
        function(target)

    shutil.rmtree(path, onerror=retry)


def delete_cases(shas: List[str], busy: set) -> Dict[str, Any]:
    """Delete case folders (verdict, reports, YARA drafts, Ghidra project, copy of the sample), the inbox copy the UI made,
    and child cases that no remaining case still lists. Cases with a waiting or running job are kept."""
    wanted = {sha for sha in shas if _SHA.match(sha) and (CASES / sha).is_dir()}
    kept = sorted(wanted & busy)
    wanted -= busy
    parents: Dict[str, set] = {}
    for folder in (item for item in CASES.iterdir() if item.is_dir() and _SHA.match(item.name)) if CASES.is_dir() else ():
        for child in _read(folder / "verdict.json").get("children") or []:
            if isinstance(child, dict) and _SHA.match(str(child.get("sha256") or "")):
                parents.setdefault(child["sha256"], set()).add(folder.name)
    grew = True
    while grew:   # a child goes too when every case that lists it is being deleted
        grew = False
        for child, owners in parents.items():
            if child not in wanted and child not in busy and owners <= wanted and (CASES / child).is_dir():
                wanted.add(child)
                grew = True
    removed, failed = [], []
    for sha in sorted(wanted):
        original = Path(str(_read(CASES / sha / "facts.json").get("original_path") or ""))
        try:
            _remove_tree(CASES / sha)
            removed.append(sha)
        except OSError as exc:
            failed.append("{0}: {1}".format(sha[:12], exc.strerror or exc))
            continue
        try:   # the copy the UI put in inbox\ (never a file elsewhere on the PC)
            if original.is_file() and INBOX.resolve() in original.resolve().parents:
                original.unlink()
                if not any(original.parent.iterdir()):
                    original.parent.rmdir()
        except OSError:
            pass
    return {"removed": removed, "kept_busy": kept, "failed": failed}


class Library:
    """Case summaries, cached by verdict.json time so the history list stays cheap."""

    def __init__(self) -> None:
        self._cache: Dict[str, Any] = {}
        self._lock = threading.Lock()

    def get(self, sha: str) -> Optional[Dict[str, Any]]:
        case = CASES / sha
        try:
            stamp = (case / "verdict.json").stat().st_mtime
        except OSError:
            return None
        with self._lock:
            hit = self._cache.get(sha)
            if hit and hit[0] == stamp:
                return hit[1]
        value = case_summary(case)
        with self._lock:
            self._cache[sha] = (stamp, value)
        return value

    def forget(self, shas: List[str]) -> None:
        with self._lock:
            for sha in shas:
                self._cache.pop(sha, None)

    def recent(self, limit: int = 200) -> List[Dict[str, Any]]:
        if not CASES.is_dir():
            return []
        stamped = []
        for item in CASES.iterdir():
            if not _SHA.match(item.name):
                continue
            try:                      # a case being deleted (Clear all) or written right now: skip it this time
                stamped.append(((item / "verdict.json").stat().st_mtime, item))
            except OSError:
                continue
        stamped.sort(key=lambda pair: pair[0], reverse=True)
        output = []
        for _stamp, item in stamped[:limit]:
            try:
                value = self.get(item.name)
            except (OSError, ValueError):
                value = None
            if value:
                output.append(value)
        return output


ACTIONS = ("triage", "ai", "upx", "emulate", "emuunpack", "dynamic", "retriage", "yara")
AI_PROVIDERS = ("claude_code", "codex", "gemini_cli", "chatgpt", "gemini", "openai", "claude")
_LIVE = ("queued", "running")
_CHAIN = ("ai", "emuunpack", "dynamic")     # one packed-sample chain: unpack, then the AI, or the AI asking for an unpack


def _action_command(job: Dict[str, Any]) -> List[str]:
    """The CLI line of a follow-up action: the same scripts an analyst runs by hand."""
    python = [sys.executable, "-I"]
    sha = job["case"]
    if job["kind"] == "yara":     # the case's verified draft into rules\\user_rules.yar, with every check of yara-save
        return python + [str(ROOT / "ai_tool.py"), "yara-save", sha, str(CASES / sha / "yara" / job["rule"])]
    if job["kind"] == "ai":
        command = python + [str(ROOT / "ai_tool.py"), "investigate", sha, "--request"]
        return command + (["--provider", job["provider"]] if job.get("provider") else [])
    command = python + [str(ROOT / "unpack_tool.py"), job["kind"], sha]
    if job["kind"] in ("emulate", "emuunpack", "dynamic"):
        command += ["--confirm", job["confirm"]]           # typed by the analyst, checked again by the gate
    if job["kind"] == "dynamic" and job.get("snapshot"):
        command.append("--snapshot-taken")
    if job["kind"] == "dynamic" and job.get("export"):
        command += ["--export", job["export"]]
    return command


class Queue:
    """One pool for every submission: ``workers`` jobs run at a time, whichever batch they came from.

    A job is a triage of one sample or a follow-up action on a case (AI investigation, UPX, emulation, mal_unpack,
    re-triage). Queued jobs can be cancelled; a running job is cancelled by ending its whole process tree.
    """

    def __init__(self, workers: int, timeout: float) -> None:
        self.workers = max(1, workers)
        self.suggested = self.workers
        self.timeout = timeout
        self.jobs: List[Dict[str, Any]] = []
        self._next = 0
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._procs: Dict[int, Any] = {}
        threading.Thread(target=self._loop, daemon=True, name="malnex-ui-queue").start()

    # --- adding -------------------------------------------------------------
    def _new(self, **values: Any) -> Dict[str, Any]:
        job = {"id": self._next, "state": "queued", "added": time.time(), **values}
        self._next += 1
        self.jobs.append(job)
        return job

    def add(self, samples: List[Path], rescan: bool, options: Optional[Dict[str, Any]] = None) -> int:
        options = options or {}
        group = "{0}-{1}".format(time.strftime("%Y%m%d-%H%M%S"), secrets.token_hex(2))
        with self._lock:
            new = []
            for sample in samples:
                try:
                    size = sample.stat().st_size
                except OSError:
                    size = 0
                new.append(self._new(kind="triage", sample=str(sample), name=sample.name, rescan=rescan, group=group,
                                     then_ai=bool(options.get("ai")), provider=str(options.get("provider") or ""),
                                     size=size, sizing=True))
        threading.Thread(target=self._estimate, args=(new,), daemon=True, name="malnex-ui-estimate").start()
        return len(samples)

    def _estimate(self, jobs: List[Dict[str, Any]]) -> None:
        """Which new samples are already analysed with the same engine and rules (shown again in a second, so they
        go first and need no worker); the rest run smallest first. Only hashing: nothing of the sample is run."""
        try:
            from engine import pipeline
            from engine.config import load_config
            from engine.intake.hashing import file_hashes
            inputs = pipeline.analysis_inputs(load_config())
        except Exception:
            inputs = None
        for job in jobs:
            quick = False
            if inputs and not job.get("rescan"):
                try:
                    sha = file_hashes(Path(job["sample"]))["sha256"]
                    quick = pipeline._reusable(CASES / sha, inputs) is not None
                except Exception:
                    quick = False
            with self._lock:
                job.update(quick=quick, sizing=False)
            self._wake.set()

    def add_action(self, kind: str, sha: str, name: str, **values: Any) -> Dict[str, Any]:
        with self._lock:
            job = dict(self._new(kind=kind, case=sha, name=name, **values))
        self._wake.set()
        return job

    # --- control ------------------------------------------------------------
    def set_workers(self, count: int) -> int:
        with self._lock:
            self.workers = max(1, min(int(count), max(1, os.cpu_count() or 1)))
        self._wake.set()
        return self.workers

    def cancel(self, ids: Optional[List[int]] = None) -> int:
        """Cancel queued and running jobs (all live jobs when ``ids`` is None)."""
        kill = []
        count = 0
        with self._lock:
            for job in self.jobs:
                if job["state"] not in _LIVE or (ids is not None and job["id"] not in ids):
                    continue
                count += 1
                if job["state"] == "queued":
                    job.update(state="cancelled", finished=time.time())
                else:
                    job["cancel"] = True
                    if job["id"] in self._procs:
                        kill.append(self._procs[job["id"]])
        for process in kill:
            try:
                batch.kill_tree(process)
            except (OSError, subprocess.SubprocessError):
                pass
        self._wake.set()
        return count

    def snapshot(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [{key: value for key, value in item.items() if key != "confirm"} for item in self.jobs]

    def busy_cases(self) -> set:
        """Cases a waiting or running job works on (a triage's case is its sample's SHA-256, known once it runs)."""
        with self._lock:
            return {item["case"] for item in self.jobs if item["state"] in _LIVE and item.get("case")} | \
                   {Path(item["sample"]).parent.name for item in self.jobs if item["state"] in _LIVE and item.get("sample")}

    def clear_done(self, ids: Optional[List[int]] = None) -> None:
        """Drop finished jobs from the list (all of them, or only ``ids``); live jobs are kept: cancel those."""
        with self._lock:
            self.jobs = [item for item in self.jobs if item["state"] in _LIVE or (ids is not None and item["id"] not in ids)]

    # --- running ------------------------------------------------------------
    def _started(self, job: Dict[str, Any], process: Any) -> None:
        with self._lock:
            self._procs[job["id"]] = process
            cancelled = job.get("cancel")
        if cancelled:                       # cancelled between scheduling and start
            batch.kill_tree(process)

    def _finish(self, job: Dict[str, Any], **values: Any) -> None:
        with self._lock:
            self._procs.pop(job["id"], None)
            if job.get("cancel"):
                values.update(state="cancelled", error="cancelled by the analyst")
            job.update(finished=time.time(), **values)
            if job.get("seconds") is None:
                job["seconds"] = round(job["finished"] - job.get("started", job["finished"]), 1)
        self._wake.set()

    def _run(self, job: Dict[str, Any]) -> None:
        try:
            if job["kind"] == "triage":
                self._triage(job)
            else:
                self._action(job)
        except Exception as exc:   # one job never stops the queue
            self._finish(job, state="error", error="{0}: {1}".format(type(exc).__name__, exc))

    def _triage(self, job: Dict[str, Any]) -> None:
        result = batch.run_one(Path(job["sample"]), self.timeout, ["--rescan"] if job["rescan"] else [], batch.RUNNER,
                               job.get("share", self.workers), lambda process: self._started(job, process))
        if job.get("share", 1) > 1 and batch._out_of_memory(result) and not job.get("cancel"):
            with self._lock:   # out of memory beside other Ghidra exports: once more, alone
                self._procs.pop(job["id"], None)
                job.update(state="queued", alone=True, note="retried alone (out of memory beside other workers)")
            self._wake.set()
            return
        case = Path(result["case"]).name if result.get("case") else ""
        self._finish(job, state="error" if result.get("error") else "done", result=result, case=case,
                     seconds=result.get("seconds"), error=result.get("error", ""))
        if job.get("then_ai") and case and not job.get("cancel") and not result.get("error"):
            self.add_action("ai", case, job["name"], provider=job.get("provider", ""), group=job.get("group"))
        self._summary(job.get("group"))

    def _line(self, job: Dict[str, Any], line: str) -> None:
        """A progress line of a running action (``[AI] turn 1/3 ...``) for the live view; the last 40 are kept."""
        if not line.strip():
            return
        with self._lock:
            lines = job.setdefault("live", [])
            lines.append(line[:300])
            del lines[:-40]
            # the status line shows the engine's own step lines ([step] / [AI] / [retriage]), not tool logs (Ghidra ...)
            match = re.match(r"\[(step|AI|retriage|unpack|dynamic|emulate)\]\s*(.*)", line.strip())
            if match:
                job["step"] = (match.group(2) if match.group(1) == "step" else line.strip())[:200]
            elif not job.get("step"):
                job["step"] = line[:200]

    def live_action(self, kind: str, sha: str) -> Optional[Dict[str, Any]]:
        """The queued or running job of this kind on this case, if there is one. The AI, the emulated unpack and
        mal_unpack are one chain (an unpack queues the AI after it, the AI queues an unpack): any of them blocks the others."""
        kinds = _CHAIN if kind in _CHAIN else (kind,)
        with self._lock:
            for job in self.jobs:
                if job["kind"] in kinds and job.get("case") == sha and job["state"] in _LIVE:
                    return dict(job)
        return None

    def _action(self, job: Dict[str, Any]) -> None:
        try:
            done = batch.run_stream(_action_command(job), self.timeout, lambda process: self._started(job, process),
                                    lambda line: self._line(job, line))
        except subprocess.TimeoutExpired:
            self._finish(job, state="error", error="timed out after {0:g} s".format(self.timeout))
            return
        output = (done.stdout or "").strip() or (done.stderr or "").strip()
        waiting = job["kind"] == "ai" and done.returncode == 3      # the AI asked the analyst (a toast) and stopped
        failed = done.returncode not in (0,) and not waiting
        if job["kind"] == "yara" and not job.get("cancel"):   # keep the case's record in step with user_rules.yar
            record = CASES / job["case"] / "yara" / "yara.json"
            data = _read(record)
            try:
                reply = json.loads(output) if output.startswith("{") else {}
            except ValueError:
                reply = {}
            data.update(saved_to_user_rules=not failed, save_message=str(reply.get("message") or output[-300:]),
                        save_checks=reply.get("checks") or [])
            try:
                record.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
            except OSError:
                pass
        if job["kind"] == "ai" and not failed and not job.get("cancel") and (CASES / job["case"] / "report.md").is_file():
            # the report shows the AI's findings: rebuild one that exists so its tab is not left behind
            self._line(job, "rebuilding report.md with the AI findings")
            try:
                batch.run_tree([sys.executable, "-I", str(ROOT / "ai_tool.py"), "report", job["case"]], 600)
            except (OSError, subprocess.TimeoutExpired):
                pass
        self._finish(job, state="error" if failed else "done", output=output[-6000:],
                     error="exit {0}".format(done.returncode) if failed else "",
                     note="waiting for your approval" if waiting else job.get("note", ""))
        if job.get("then_ai") and job["kind"] in ("emuunpack", "dynamic") and not job.get("cancel"):
            # an unpack the analyst approved for the AI: the investigation goes on (the unpacked chain, or the next
            # method when this one failed: the plan never repeats a method that was tried)
            self.add_action("ai", job["case"], job["name"], provider=job.get("provider", ""))

    def drop_cases(self, shas: List[str]) -> None:
        """Forget finished jobs of deleted cases (live ones are kept: a running job is cancelled, not hidden)."""
        gone = set(shas)
        with self._lock:
            self.jobs = [item for item in self.jobs if item["state"] in _LIVE or not (
                item.get("case") in gone or (item.get("sample") and Path(item["sample"]).parent.name in gone))]

    def _summary(self, group: Optional[str]) -> None:
        if not group:
            return
        with self._lock:
            mine = [item for item in self.jobs if item.get("group") == group and item["kind"] == "triage"]
            if any(item["state"] in _LIVE for item in mine):
                return
            results = [item["result"] for item in mine if item.get("result")]
        if results:
            try:
                batch.write_summary(results, REPORTS)
            except OSError:
                pass

    def _loop(self) -> None:
        while True:
            self._wake.wait(1.0)
            self._wake.clear()
            with self._lock:
                running = [item for item in self.jobs if item["state"] == "running" and not item.get("quick")]
                sizing = {item.get("group") for item in self.jobs
                          if item.get("sizing") and time.time() - item["added"] < 15}   # a batch is ordered once it is hashed
                waiting = [item for item in self.jobs if item["state"] == "queued"
                           and not (item["kind"] == "triage" and item.get("group") in sizing)]
                start = [item for item in waiting if item.get("quick")][:max(0, 6 - sum(
                    1 for item in self.jobs if item["state"] == "running" and item.get("quick")))]
                # already analysed: shown again from its case, no Ghidra, no worker taken
                queued = sorted((item for item in waiting if not item.get("quick")),
                                key=lambda item: (item["kind"] == "triage", item.get("size", 0), item["id"]))
                quick, start = start, []
                if not any(item.get("alone") for item in running):
                    for job in queued:
                        if len(running) + len(start) >= self.workers:
                            break
                        if job.get("alone"):
                            if running or start:
                                break          # wait until it can run on its own
                            start.append(job)
                            break
                        start.append(job)
                start += quick
                for job in start:
                    job.update(state="running", started=time.time(), cancel=False,
                               share=1 if job.get("alone") else self.workers)
            for job in start:
                threading.Thread(target=self._run, args=(job,), daemon=True, name="malnex-ui-job-{0}".format(job["id"])).start()


class Gates:
    """What the options panel may offer: ai.enabled and the emulation / dynamic gate of this host (cached a minute)."""

    def __init__(self) -> None:
        self._value: Optional[Dict[str, Any]] = None
        self._stamp = 0.0
        self._lock = threading.Lock()

    def get(self) -> Dict[str, Any]:
        with self._lock:
            if self._value is not None and time.time() - self._stamp < 60:
                return self._value
        from engine.config import load_config
        from engine.unpack import gate

        config = load_config()
        ai = config.get("ai") if isinstance(config.get("ai"), dict) else {}
        try:
            facts = gate.host_facts()
            results = {name: gate.evaluate(config, facts, "0" * 64, "0" * 64, dynamic, True)
                       for name, dynamic in (("emulation", False), ("dynamic", True))}
            host = {name: list(result.reasons) for name, result in results.items()}
            waived = {name: list(result.warnings) for name, result in results.items()}
        except Exception as exc:
            host = {name: ["gate error: " + type(exc).__name__] for name in ("emulation", "dynamic")}
            waived = {}
        value = {"ai": {"enabled": ai.get("enabled") is True, "provider": str(ai.get("provider") or ""),
                        "providers": list(AI_PROVIDERS)},
                 # host requirements only: the sample's SHA-256 and the snapshot are confirmed per job
                 "emulation": {"ready": not host["emulation"], "missing": host["emulation"], "risk": waived.get("emulation", [])},
                 "dynamic": {"ready": not host["dynamic"], "missing": host["dynamic"], "risk": waived.get("dynamic", [])}}
        with self._lock:
            self._value, self._stamp = value, time.time()
        return value

    def forget(self) -> None:
        with self._lock:
            self._value = None


class Settings:
    """The AI settings the analyst changes in the UI: ai.enabled / provider / model in config\\pipeline.json, and the
    providers' own sign-in (the CLIs' browser login, ChatGPT's browser OAuth). API keys are never typed or stored here:
    they come from the environment variable or the IDA plugin's key store, and only their source is shown."""

    KINDS = {"claude_code": "cli", "codex": "cli", "gemini_cli": "cli", "chatgpt": "browser",
             "gemini": "key", "openai": "key", "claude": "key"}

    def __init__(self, gates: "Gates") -> None:
        self.gates = gates
        self._lock = threading.Lock()
        self._busy: Dict[str, str] = {}
        self._message: Dict[str, Dict[str, Any]] = {}
        self._status: Dict[str, Any] = {}
        self._stamp = 0.0

    @staticmethod
    def _status_of(config: Dict[str, Any], name: str) -> Dict[str, Any]:
        from engine.ai import agent_clis, session

        kind = Settings.KINDS[name]
        try:
            if kind == "cli":
                found = agent_clis.status(name, session.cli_path(config, name))
                return {"installed": bool(found.get("installed")), "signed_in": bool(found.get("signed_in")),
                        "detail": str(found.get("detail") or "")}
            if kind == "browser":
                from ida_ai_malware_analyst_plugin.llm import chatgpt

                try:
                    record = chatgpt._load_credentials()
                except Exception:
                    record = None
                email = chatgpt.signed_in_email() if record else None
                return {"installed": True, "signed_in": bool(record),
                        "detail": ("signed in" + (" as " + email if email else "")) if record else "not signed in"}
            from ida_ai_malware_analyst_plugin.core import keystore

            source = keystore.key_source(name)
            names = " or ".join(keystore.KEY_ENV_VARS.get(name, ()))
            return {"installed": True, "signed_in": bool(source),
                    "detail": ("API key from " + (source[4:] + " (environment)" if source.startswith("env:") else "the IDA plugin's key store"))
                    if source else "no API key: set " + names + " in the environment"}
        except Exception as exc:   # a broken CLI never breaks the panel
            return {"installed": False, "signed_in": False, "detail": "{0}: {1}".format(type(exc).__name__, str(exc)[:160])}

    def view(self, refresh: bool = False) -> Dict[str, Any]:
        from engine.ai import session
        from engine.config import load_config

        config = load_config()
        ai = config.get("ai") if isinstance(config.get("ai"), dict) else {}
        active = session.provider_name(config)
        with self._lock:
            stale = refresh or time.time() - self._stamp > 30 or not self._status
        if stale:
            found = {name: self._status_of(config, name) for name in session.PROVIDERS}
            with self._lock:
                self._status, self._stamp = found, time.time()
        with self._lock:
            rows = [dict(self._status.get(name) or {}, provider=name, label=label, kind=self.KINDS.get(name, "key"),
                         active=name == active, busy=self._busy.get(name, ""), message=self._message.get(name))
                    for name, label in session.PROVIDERS.items()]
        models = ai.get("models") if isinstance(ai.get("models"), dict) else {}
        sections = {name: config.get(name) if isinstance(config.get(name), dict) else {} for name in ("emulation", "dynamic")}
        return {"enabled": ai.get("enabled") is True, "provider": active,
                "model": str(models.get(active) or (ai.get("model") or "")), "providers": rows,
                "allow_network": {name: section.get("allow_network") is True for name, section in sections.items()},
                "auto_unpack": sections["emulation"].get("auto_unpack") is True,
                "emulation_enabled": sections["emulation"].get("enabled") is True}

    def save(self, values: Dict[str, Any]) -> Dict[str, Any]:
        """Write the AI choices into config\\pipeline.json (the PC's own settings file; the other keys are kept)."""
        from engine.ai import session

        path = ROOT / "config" / "pipeline.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig")) if path.is_file() else {}
        except ValueError as exc:
            raise ValueError("config\\pipeline.json is not valid JSON: {0}".format(exc)) from None
        for name in ("emulation", "dynamic"):   # the analyst's own risk switch: the network check of the isolation gate
            key = name + "_allow_network"
            if key in values:
                section = data.get(name) if isinstance(data.get(name), dict) else {}
                section["allow_network"] = values[key] is True
                data[name] = section
        if "auto_unpack" in values:   # standing consent: emulate known packer stubs to the OEP in every triage
            section = data.get("emulation") if isinstance(data.get("emulation"), dict) else {}
            section["auto_unpack"] = values["auto_unpack"] is True
            data["emulation"] = section
        ai = data.get("ai") if isinstance(data.get("ai"), dict) else {}
        if "enabled" in values:
            ai["enabled"] = values["enabled"] is True
        provider = str(values.get("provider") or "").strip().lower()
        if provider:
            if provider not in session.PROVIDERS:
                raise ValueError("unknown AI provider: " + provider)
            ai["provider"] = provider
        if "model" in values:
            model = str(values.get("model") or "").strip()
            if len(model) > 120 or not re.match(r"^[A-Za-z0-9._:/-]*$", model):
                raise ValueError("model names are letters, digits and . _ : / -")
            models = ai.get("models") if isinstance(ai.get("models"), dict) else {}
            models[provider or str(ai.get("provider") or "claude_code")] = model
            ai["models"] = models
        data["ai"] = ai
        temp = path.with_suffix(".json.tmp")
        temp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(temp, path)
        self.gates.forget()
        return self.view()

    def start(self, provider: str, action: str) -> None:
        kind = self.KINDS.get(provider)
        if kind is None:
            raise ValueError("unknown AI provider: " + provider)
        if action not in ("login", "logout", "test") or (kind == "key" and action != "test"):
            raise ValueError("{0} is not available for {1} (an API key comes from the environment)".format(action, provider))
        with self._lock:
            if self._busy.get(provider):
                raise ValueError("{0} is already busy: {1}".format(provider, self._busy[provider]))
            self._busy[provider] = action
            self._message.pop(provider, None)
        threading.Thread(target=self._run, args=(provider, action), daemon=True).start()

    def _run(self, provider: str, action: str) -> None:
        from engine.ai import agent_clis, session
        from engine.config import load_config

        ok, text = True, ""
        try:
            config = load_config()
            kind = self.KINDS[provider]
            if action == "test":
                health = session.build_provider(config, provider, check_enabled=False).health_check()
                ok = bool(health.available)
                text = ("works" + (" (model " + health.model + ")" if getattr(health, "model", "") else "")) if ok else str(health.detail or "not available")
            elif kind == "cli":
                found = (agent_clis.sign_in if action == "login" else agent_clis.sign_out)(provider, session.cli_path(config, provider))
                ok = bool(found.get("signed_in")) == (action == "login")
                text = str(found.get("detail") or "")
            else:
                from ida_ai_malware_analyst_plugin.llm import chatgpt

                text = str((chatgpt.sign_in() if action == "login" else chatgpt.sign_out()) or "done")
        except Exception as exc:
            ok, text = False, "{0}: {1}".format(type(exc).__name__, str(exc)[:240])
        with self._lock:
            self._busy.pop(provider, None)
            self._message[provider] = {"ok": ok, "action": action, "text": text, "at": time.time()}
            self._stamp = 0.0      # status again on the next view
        self.gates.forget()


def _page(token: str) -> bytes:
    text = (HERE / "index.html").read_text(encoding="utf-8")
    return text.replace("{{VERSION}}", __version__).replace("{{TOKEN}}", token).encode("utf-8")


def make_handler(token: str, jobs: Queue, library: Library, port_box: List[int], gates: Optional[Gates] = None):
    gates = gates or Gates()
    settings = Settings(gates)

    class Handler(BaseHTTPRequestHandler):
        server_version = "malnex-ui"
        sys_version = ""

        def log_message(self, *_args: Any) -> None:   # quiet console
            return

        # --- guards ---------------------------------------------------------
        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").lower()
            return host in ("127.0.0.1:{0}".format(port_box[0]), "localhost:{0}".format(port_box[0]))

        def _token_ok(self, query: Dict[str, List[str]]) -> bool:
            jar = cookies.SimpleCookie(self.headers.get("Cookie") or "")
            given = [self.headers.get("X-Malnex-Token") or "", (query.get("t") or [""])[0],
                     jar["malnex"].value if "malnex" in jar else ""]
            return any(secrets.compare_digest(item, token) for item in given if item)

        def _send(self, code: int, body: bytes, kind: str = "application/json", extra: Optional[Dict[str, str]] = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", kind + ("; charset=utf-8" if kind.startswith(("text/", "application/json")) else ""))
            self.send_header("Content-Length", str(len(body)))
            if "Cache-Control" not in (extra or {}):
                self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, value: Any, code: int = 200) -> None:
            self._send(code, json.dumps(value, ensure_ascii=False, default=str).encode("utf-8"))

        def _gate(self) -> Optional[Dict[str, List[str]]]:
            url = urlparse(self.path)
            query = parse_qs(url.query)
            if not self._host_ok():
                self._send(403, b'{"error": "bad host"}')
                return None
            if not self._token_ok(query):
                self._send(403, b'{"error": "open the link malnex ui printed (it carries the session token)"}')
                return None
            return query

        # --- routes ---------------------------------------------------------
        def do_GET(self) -> None:  # noqa: N802
            query = self._gate()
            if query is None:
                return
            path = urlparse(self.path).path
            if path == "/":
                cookie = "malnex={0}; Path=/; HttpOnly; SameSite=Strict".format(token)
                self._send(200, _page(token), "text/html", {"Set-Cookie": cookie, "Content-Security-Policy":
                           "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                           "frame-ancestors 'none'"})
            elif path == "/logo.svg":
                self._send(200, (HERE / "logo.svg").read_bytes(), "image/svg+xml", {"Cache-Control": "max-age=86400"})
            elif path == "/api/state":
                self._json({"version": __version__, "api": API_LEVEL, "stale": _code_stamp() > _CODE, "workers": jobs.workers, "suggested_workers": jobs.suggested,
                            "max_workers": max(1, os.cpu_count() or 1), "jobs": jobs.snapshot(),
                            "approvals": pending_approvals(library),
                            "cases": library.recent(int((query.get("limit") or ["200"])[0]))})
            elif path == "/api/gates":
                self._json(gates.get())
            elif path == "/api/settings":
                self._json(settings.view(refresh=bool((query.get("refresh") or [""])[0])))
            elif path == "/api/case":
                sha = (query.get("sha256") or [""])[0]
                if _SHA.match(sha) and (CASES / sha).is_dir():
                    self._json(case_detail(sha))
                else:
                    self._json({"error": "no such case"}, 404)
            elif path.startswith("/case/"):
                self._case_file(path)
            else:
                self._send(404, b'{"error": "not found"}')

        def _case_file(self, path: str) -> None:
            parts = [unquote(part) for part in path.split("/")[2:]]
            if len(parts) != 2 or not _SHA.match(parts[0]) or parts[1] not in CASE_FILES:
                self._send(404, b'{"error": "not found"}')
                return
            target = CASES / parts[0] / parts[1]
            try:
                body = target.read_bytes()
            except OSError:
                self._send(404, b'{"error": "not found"}')
                return
            # Reports quote sample strings: show them in a sandbox (own origin, no access to this UI or its token).
            self._send(200, body, CASE_FILES[parts[1]], {"Content-Security-Policy": "sandbox allow-popups; default-src 'none'; "
                                                          "style-src 'unsafe-inline'; img-src data:"})

        def do_POST(self) -> None:  # noqa: N802
            query = self._gate()
            if query is None:
                return
            if self.headers.get("X-Malnex-Token") != token:   # API writes need the header, not only the cookie
                self._send(403, b'{"error": "token header missing"}')
                return
            path = urlparse(self.path).path
            length = int(self.headers.get("Content-Length") or 0)
            if path == "/api/upload":
                self._upload(query, length)
                return
            if length > 1024 * 1024:
                self._send(413, b'{"error": "request too large"}')
                return
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                self._send(400, b'{"error": "bad json"}')
                return
            if path == "/api/triage":
                lines = [line.strip().strip('"') for line in str(body.get("paths") or "").splitlines() if line.strip()]
                missing = [line for line in lines if not Path(line).exists()]
                samples = [item for item in batch.collect([line for line in lines if line not in missing],
                                                          bool(body.get("recursive"))) if item.is_file()]
                options = {"ai": bool(body.get("ai")), "provider": str(body.get("provider") or "")}
                if options["provider"] and options["provider"] not in AI_PROVIDERS:
                    self._json({"error": "unknown AI provider"}, 400)
                    return
                added = jobs.add(samples, bool(body.get("rescan")), options) if samples else 0
                self._json({"added": added, "missing": missing})
            elif path == "/api/cancel":
                ids = body.get("ids")
                ids = None if body.get("all") else [int(item) for item in ids or [] if isinstance(item, int)]
                self._json({"cancelled": jobs.cancel(ids)})
            elif path == "/api/workers":
                try:
                    self._json({"workers": jobs.set_workers(int(body.get("workers")))})
                except (TypeError, ValueError):
                    self._json({"error": "workers must be a number"}, 400)
            elif path == "/api/delete":
                if body.get("all"):
                    if any(item["state"] in _LIVE for item in jobs.snapshot()):
                        self._json({"error": "cancel or wait for the queue first: jobs are still running"}, 409)
                        return
                    shas = [item.name for item in CASES.iterdir() if item.is_dir() and _SHA.match(item.name)] if CASES.is_dir() else []
                else:
                    shas = [str(item).lower() for item in body.get("sha256s") or [] if isinstance(item, str)]
                result = delete_cases(shas, jobs.busy_cases())
                library.forget(result["removed"])
                jobs.drop_cases(result["removed"])
                self._json(result)
            elif path == "/api/action":
                self._action(body)
            elif path == "/api/settings":
                try:
                    self._json(settings.save({key: body[key] for key in ("enabled", "provider", "model", "emulation_allow_network",
                                                                         "dynamic_allow_network", "auto_unpack") if key in body}))
                except ValueError as exc:
                    self._json({"error": str(exc)}, 400)
            elif path == "/api/signin":
                try:
                    settings.start(str(body.get("provider") or ""), str(body.get("action") or ""))
                    self._json({"started": True})
                except ValueError as exc:
                    self._json({"error": str(exc)}, 409)
            elif path == "/api/clear":
                ids = body.get("ids")
                jobs.clear_done([int(item) for item in ids if str(item).isdigit()] if isinstance(ids, list) else None)
                self._json({"ok": True})
            elif path == "/api/approve":
                self._approve(body)
            elif path == "/api/open":
                sha = str(body.get("sha256") or "")
                if _SHA.match(sha) and (CASES / sha).is_dir() and os.name == "nt":
                    os.startfile(str(CASES / sha))   # noqa: S606 - opens the case folder in Explorer
                    self._json({"ok": True})
                else:
                    self._json({"error": "no such case"}, 404)
            elif path == "/api/report":
                sha = str(body.get("sha256") or "")
                if not (_SHA.match(sha) and (CASES / sha).is_dir()):
                    self._json({"error": "no such case"}, 404)
                    return
                done = batch.run_tree([sys.executable, "-I", str(ROOT / "ai_tool.py"), "report", sha], 600)
                self._json({"ok": done.returncode == 0, "output": (done.stdout or done.stderr)[-2000:]})
            else:
                self._send(404, b'{"error": "not found"}')

        def _approve(self, body: Dict[str, Any]) -> None:
            """The analyst's answer to an AI request. Approve: the unpack is queued (and the AI investigation runs again
            after it) or the learned recipe is activated; decline: the request is dropped."""
            from engine.ai import unpack_plan

            sha = str(body.get("sha256") or "").lower()
            if not (_SHA.match(sha) and (CASES / sha).is_dir()):
                self._json({"error": "no such case"}, 404)
                return
            found = next((item for item in unpack_plan.approvals(CASES / sha) if item.get("id") == body.get("id")), None)
            if found is None:
                self._json({"error": "this request was already answered"}, 404)
                return
            if body.get("approve") is not True:
                unpack_plan.resolve(CASES / sha, found["id"])
                self._json({"ok": True, "declined": found["kind"]})
                return
            name = str((library.get(sha) or {}).get("name") or sha[:16])
            if found["kind"] == "activate":
                done = batch.run_tree([sys.executable, "-I", str(ROOT / "knowledge_tool.py"), "activate", str(found.get("target"))], 300)
                if done.returncode == 0:
                    unpack_plan.resolve(CASES / sha, found["id"])
                self._json({"ok": done.returncode == 0, "output": ((done.stdout or "") + (done.stderr or "")).strip()[-600:]})
                return
            if found["kind"] not in ("emuunpack", "dynamic"):
                self._json({"error": "unknown request"}, 400)
                return
            if str(body.get("confirm") or "").strip().lower() != sha:   # this very sample (the gate checks it again)
                self._json({"error": "the confirmation names another sample"}, 400)
                return
            if found["kind"] == "dynamic" and body.get("snapshot") is not True:
                self._json({"error": "confirm that a revertible VM snapshot was taken"}, 400)
                return
            if jobs.live_action(found["kind"], sha) is None:
                jobs.add_action(found["kind"], sha, name, confirm=sha, snapshot=found["kind"] == "dynamic",
                                then_ai=found.get("then") == "ai", provider=str(found.get("provider") or ""))
            unpack_plan.resolve(CASES / sha, found["id"])
            self._json({"ok": True, "queued": found["kind"]})

        def _action(self, body: Dict[str, Any]) -> None:
            kind, sha = str(body.get("kind") or ""), str(body.get("sha256") or "").lower()
            if kind not in ACTIONS[1:] or not (_SHA.match(sha) and (CASES / sha).is_dir()):
                self._json({"error": "unknown action or case"}, 400)
                return
            values: Dict[str, Any] = {}
            if kind == "yara":
                rule = str(_read(CASES / sha / "yara" / "yara.json").get("file") or "")
                if not rule or not (CASES / sha / "yara" / rule).is_file():
                    self._json({"error": "this case has no verified draft rule"}, 400)
                    return
                values["rule"] = rule
            if kind == "ai":
                provider = str(body.get("provider") or "")
                if provider and provider not in AI_PROVIDERS:
                    self._json({"error": "unknown AI provider"}, 400)
                    return
                values["provider"] = provider
            if kind in ("emulate", "emuunpack", "dynamic"):
                confirm = str(body.get("confirm") or "").strip().lower()
                if confirm != sha:   # the analyst confirms this very sample (the gate checks it again)
                    self._json({"error": "type or paste the sample's full SHA-256 to confirm"}, 400)
                    return
                if kind == "dynamic" and body.get("snapshot") is not True:
                    self._json({"error": "confirm that a revertible VM snapshot was taken"}, 400)
                    return
                values.update(confirm=confirm, snapshot=kind == "dynamic")
                export = str(body.get("export") or "").strip()
                if export and not re.fullmatch(r"#?\w[\w@?$.]{0,127}", export):
                    self._json({"error": "export names are letters, digits and _ @ ? $ . (or #ordinal)"}, 400)
                    return
                if kind == "dynamic" and export:
                    values["export"] = export
            busy = jobs.live_action(kind, sha)
            if busy is not None:     # one at a time per case and kind: a second click shows the running one
                self._json({"queued": busy["id"], "already": busy["state"], "busy_kind": busy["kind"]})
                return
            asked = [item for item in unpack_plan.approvals(CASES / sha) if item.get("kind") in ("emuunpack", "dynamic")]
            if kind in _CHAIN and asked:   # the AI already asked to unpack it: the toast answers that, not a new run
                self._json({"waiting": asked[0]["kind"]})
                return
            summary = library.get(sha) or {}
            job = jobs.add_action(kind, sha, str(summary.get("name") or sha[:16]), **values)
            self._json({"queued": job["id"]})

        def _upload(self, query: Dict[str, List[str]], length: int) -> None:
            if length <= 0 or length > MAX_UPLOAD:
                self._send(413, b'{"error": "file empty or over 1 GiB"}')
                return
            name = _SAFE_NAME.sub("_", Path(unquote((query.get("name") or ["sample.bin"])[0])).name).strip(" .") or "sample.bin"
            batch_id = _SAFE_NAME.sub("_", (query.get("batch") or [""])[0])[:40] or time.strftime("%Y%m%d-%H%M%S")
            folder = INBOX / batch_id
            folder.mkdir(parents=True, exist_ok=True)
            target = folder / name
            stem, index = target.stem, 1
            while target.exists():
                target = folder / "{0}_{1}{2}".format(stem, index, target.suffix)
                index += 1
            remaining = length
            with open(target, "wb") as handle:
                while remaining:
                    chunk = self.rfile.read(min(remaining, 1024 * 1024))
                    if not chunk:
                        break
                    handle.write(chunk)
                    remaining -= len(chunk)
            if remaining:
                target.unlink(missing_ok=True)
                self._send(400, b'{"error": "upload interrupted"}')
                return
            # saved only: the sample is queued when the analyst presses Start triage (POST /api/triage)
            self._json({"saved": str(target)})

    return Handler


def serve(port: int = 0, workers: Optional[int] = None, timeout: float = batch.DEFAULT_TIMEOUT, open_browser: bool = True) -> int:
    token = secrets.token_urlsafe(24)
    port_box = [0]
    jobs = Queue(workers or batch.default_workers(), timeout)
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(token, jobs, Library(), port_box, Gates()))
    server.daemon_threads = True
    port_box[0] = server.server_address[1]
    url = "http://127.0.0.1:{0}/?t={1}".format(port_box[0], token)
    print("MALNEX_Agent {0} UI - static triage only, the samples are never run.".format(__version__))
    print("Open: " + url)
    print("Workers: {0} at a time. Close this window (or Ctrl+C) to stop.".format(jobs.workers), flush=True)
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
