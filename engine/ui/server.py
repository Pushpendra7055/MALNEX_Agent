"""malnex ui: a local browser front end for the static triage. Nothing is executed.

Only 127.0.0.1 listens, and every request must carry the session token the launcher opened the browser with
(cookie or header) plus a Host header naming this server. Samples are triaged by ``engine.batch.run_one``: one
``run_triage.py`` process each, at most ``workers`` at a time, exactly as ``malnex batch`` does.
"""

from __future__ import annotations

import json
import os
import queue
import re
import secrets
import sys
import threading
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, unquote, urlparse

from engine import ROOT, __version__, batch
from engine.analysis import final_verdict

HERE = Path(__file__).resolve().parent
CASES = ROOT / "cases"
INBOX = ROOT / "inbox"
REPORTS = ROOT / "reports"
MAX_UPLOAD = 1024 * 1024 * 1024          # 1 GiB per file
CASE_FILES = {"report.html": "text/html", "report.md": "text/plain", "triage.md": "text/plain", "ioc.csv": "text/plain",
              "ioc.json": "application/json", "verdict.json": "application/json", "facts.json": "application/json"}
_SHA = re.compile(r"^[0-9a-f]{64}$")
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._ -]+")
_FIELDS = ("final", "classification", "subtype", "confidence", "score", "reason", "next_step", "warnings", "needs_review",
           "family")


def _read(path: Path) -> Dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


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
            "kind": facts.get("kind") or facts.get("route") or "",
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


def case_detail(sha: str) -> Dict[str, Any]:
    """The tabs of one case: triage text, YARA drafts with their check, indicators. All of it is sample-derived data."""
    case = CASES / sha
    rules = [{"name": item.name, "text": _text(item)} for item in sorted((case / "yara").glob("*.yar"))] if (case / "yara").is_dir() else []
    check = _read(case / "yara" / "yara.json")
    iocs = _read(case / "ioc.json").get("indicators") or []
    return {"sha256": sha, "triage": _text(case / "triage.md"), "report_md": _text(case / "report.md"),
            "yara": rules, "yara_check": check, "iocs": [item for item in iocs if isinstance(item, dict)][:2000]}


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

    def recent(self, limit: int = 200) -> List[Dict[str, Any]]:
        if not CASES.is_dir():
            return []
        folders = [item for item in CASES.iterdir() if item.is_dir() and _SHA.match(item.name) and (item / "verdict.json").is_file()]
        folders.sort(key=lambda item: (item / "verdict.json").stat().st_mtime, reverse=True)
        return [value for value in (self.get(item.name) for item in folders[:limit]) if value]


class Queue:
    """Samples waiting, running and done; one batch runs at a time, ``workers`` samples in parallel."""

    def __init__(self, workers: int, timeout: float) -> None:
        self.workers = max(1, workers)
        self.timeout = timeout
        self.jobs: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        self._todo: "queue.Queue[List[int]]" = queue.Queue()
        threading.Thread(target=self._loop, daemon=True, name="malnex-ui-queue").start()

    def add(self, samples: List[Path], rescan: bool) -> int:
        with self._lock:
            start = len(self.jobs)
            for sample in samples:
                self.jobs.append({"id": len(self.jobs), "sample": str(sample), "name": sample.name, "state": "queued",
                                  "rescan": rescan, "added": time.time()})
            ids = list(range(start, len(self.jobs)))
        self._todo.put(ids)
        return len(ids)

    def snapshot(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(item) for item in self.jobs]

    def clear_done(self) -> None:
        with self._lock:
            self.jobs = [item for item in self.jobs if item["state"] in ("queued", "running")]
            for index, item in enumerate(self.jobs):
                item["id"] = index

    def _set(self, job: Dict[str, Any], **values: Any) -> None:
        with self._lock:
            job.update(values)

    def _run(self, job: Dict[str, Any], workers: int) -> Dict[str, Any]:
        self._set(job, state="running", started=time.time())
        result = batch.run_one(Path(job["sample"]), self.timeout, ["--rescan"] if job["rescan"] else [], batch.RUNNER, workers)
        case = Path(result["case"]).name if result.get("case") else ""
        self._set(job, state="error" if result.get("error") else "done", result=result, case=case,
                  seconds=result.get("seconds"))
        return result

    def _loop(self) -> None:
        while True:
            ids = self._todo.get()
            with self._lock:
                todo = [self.jobs[index] for index in ids if index < len(self.jobs)]
            results = []
            retry = []
            with ThreadPoolExecutor(max_workers=self.workers) as pool:
                for job, result in zip(todo, pool.map(lambda item: self._run(item, self.workers), todo)):
                    if self.workers > 1 and batch._out_of_memory(result):
                        retry.append(job)
                    else:
                        results.append(result)
            for job in retry:    # out of memory beside other Ghidra exports: once more, alone
                self._set(job, state="queued", note="retried alone (out of memory beside other workers)")
                results.append(self._run(job, 1))
            if results:
                try:
                    batch.write_summary(results, REPORTS)
                except OSError:
                    pass


def _page(token: str) -> bytes:
    text = (HERE / "index.html").read_text(encoding="utf-8")
    return text.replace("{{VERSION}}", __version__).replace("{{TOKEN}}", token).encode("utf-8")


def make_handler(token: str, jobs: Queue, library: Library, port_box: List[int]):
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
                self._json({"version": __version__, "workers": jobs.workers, "jobs": jobs.snapshot(),
                            "cases": library.recent(int((query.get("limit") or ["200"])[0]))})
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
                added = jobs.add(samples, bool(body.get("rescan"))) if samples else 0
                self._json({"added": added, "missing": missing})
            elif path == "/api/clear":
                jobs.clear_done()
                self._json({"ok": True})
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
            added = jobs.add([target], (query.get("rescan") or ["0"])[0] == "1")
            self._json({"added": added, "saved": str(target)})

    return Handler


def serve(port: int = 0, workers: Optional[int] = None, timeout: float = batch.DEFAULT_TIMEOUT, open_browser: bool = True) -> int:
    token = secrets.token_urlsafe(24)
    port_box = [0]
    jobs = Queue(workers or batch.default_workers(), timeout)
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(token, jobs, Library(), port_box))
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
