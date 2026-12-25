"""L4 providers through the analyst's own signed-in agent CLIs: Claude Code, Codex CLI and Gemini CLI.

Sign-in is always the CLI's own browser login; malnex never sees or stores a token:

* ``claude_code``: ``claude auth login`` (claude.ai plan or Console), vendored ``llm/claude_code_cli.py``;
* ``codex``: ``codex login`` (ChatGPT plan; ``--device-auth`` for a PC without a browser);
* ``gemini_cli``: ``gemini`` with "Login with Google" (Google account; the CLI keeps ``~/.gemini/oauth_creds.json``).

Each request is one headless, single-turn run without tools, so text from a sample cannot make the model act:

* an empty temporary working folder (no project instructions, skills or settings are picked up);
* codex: ``exec --sandbox read-only --ephemeral --ignore-user-config --ignore-rules``, the shell, browser, apps,
  plugins, agents and images features off, web search off;
* gemini: a temporary system-settings file that registers no tools and no MCP servers, no extensions;
* the prompt on stdin (no command-line length limit).

Usage counts against the account the CLI is signed in to.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from ida_ai_malware_analyst_plugin.llm.base import (
    LLMProvider,
    LLMProviderError,
    LLMRequest,
    LLMResponse,
    ProviderHealth,
    usage_from,
)

JSON_MODE_INSTRUCTION = "Respond with a single valid JSON object only - no prose before or after it and no Markdown code fences."
PROBE_PROMPT = "Reply with the single word OK."
MIN_TIMEOUT_SECONDS = 300.0
STATUS_TIMEOUT_SECONDS = 30.0
SIGN_IN_TIMEOUT_SECONDS = 600.0
MAX_ERROR_TEXT = 300
_CREATE_NO_WINDOW = 0x08000000
_CREATE_NEW_CONSOLE = 0x00000010

#: provider -> (label, executable name, sign-in)
CLIS: Dict[str, Tuple[str, str, str]] = {
    "claude_code": ("Claude Code", "claude", "claude auth login (browser)"),
    "codex": ("Codex CLI", "codex", "codex login (browser, ChatGPT plan)"),
    "gemini_cli": ("Gemini CLI", "gemini", "gemini, Login with Google (browser)"),
}
#: codex features that could act or reach out; all are turned off for a malnex request
CODEX_OFF = ("shell_tool", "unified_exec", "apps", "plugins", "browser_use", "browser_use_external", "computer_use",
             "image_generation", "multi_agent", "view_image", "memories", "hooks", "in_app_browser", "goals")
GEMINI_NO_TOOL = "malnex_no_tools"


class AgentCliError(LLMProviderError):
    """The CLI is missing, not signed in, or a request through it failed."""


def _clean(value: Any, limit: int = MAX_ERROR_TEXT) -> str:
    return " ".join(str(value or "").split())[:limit]


def _flags(new_console: bool = False) -> int:
    if os.name != "nt":
        return 0
    return _CREATE_NEW_CONSOLE if new_console else _CREATE_NO_WINDOW


# -- locating the CLI ----------------------------------------------------------------------------------

def find_cli(name: str, configured: str = "") -> Optional[Path]:
    """``name``(.exe/.cmd): the configured file or folder, PATH, then the usual npm and user installs."""
    text = (configured or "").strip().strip('"')
    candidates: List[Path] = []
    suffixes = ("{0}.exe", "{0}.cmd", "{0}")
    if text:
        given = Path(os.path.expandvars(os.path.expanduser(text)))
        candidates += [given / pattern.format(name) for pattern in suffixes] if given.is_dir() else [given]
    else:
        for pattern in suffixes[:2]:
            found = shutil.which(pattern.format(name))
            if found:
                candidates.append(Path(found))
        home = Path(os.environ.get("USERPROFILE") or os.path.expanduser("~"))
        candidates += [home / ".local" / "bin" / "{0}.exe".format(name)]
        appdata = os.environ.get("APPDATA")
        if appdata:
            candidates.append(Path(appdata) / "npm" / "{0}.cmd".format(name))
        if os.name != "nt":
            found = shutil.which(name)
            if found:
                candidates.append(Path(found))
    for candidate in candidates:
        # only a file actually named after the CLI is ever run (a mistyped path never launches another program)
        if candidate.name.lower().startswith(name) and candidate.suffix.lower() in ("", ".exe", ".cmd") and candidate.is_file():
            return candidate
    return None


# -- processes this module started ------------------------------------------------------------------------

_LOCK = threading.Lock()
_RUNNING: "set" = set()


def _stop(process: subprocess.Popen) -> None:
    """Stop the process and its children (a .cmd shim starts node, which starts the CLI)."""
    if process.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(process.pid)], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, creationflags=_CREATE_NO_WINDOW)
    try:
        process.kill()
    except OSError:
        pass


def shutdown() -> None:
    with _LOCK:
        running = list(_RUNNING)
        _RUNNING.clear()
    for process in running:
        _stop(process)


def _run(args: List[str], stdin: bytes, cwd: str, env: Dict[str, str], timeout: float, label: str) -> Tuple[int, bytes, bytes]:
    try:
        process = subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, creationflags=_flags())
    except OSError as exc:
        raise AgentCliError("Could not start {0}: {1}".format(label, _clean(exc)))
    with _LOCK:
        _RUNNING.add(process)
    try:
        out, err = process.communicate(stdin, timeout=timeout)
    except subprocess.TimeoutExpired:
        _stop(process)
        process.communicate()
        raise AgentCliError("{0} did not answer within {1:g} s".format(label, timeout))
    finally:
        with _LOCK:
            _RUNNING.discard(process)
    return process.returncode, out, err


def _quick(args: List[str], env: Optional[Dict[str, str]] = None) -> Tuple[int, str]:
    try:
        done = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=STATUS_TIMEOUT_SECONDS, creationflags=_flags(), env=env)
    except subprocess.TimeoutExpired:
        return -1, "timed out"
    except OSError as exc:
        return -1, _clean(exc)
    return done.returncode, (done.stdout + done.stderr).decode("utf-8", "replace")


def _join(system_text: str, prompt: str) -> str:
    """CLIs without a system-prompt option get the instructions first, then the data."""
    if not system_text:
        return prompt
    return "=== INSTRUCTIONS ===\n{0}\n\n=== REQUEST ===\n{1}".format(system_text, prompt)


def _system(request: LLMRequest) -> str:
    text = request.system_instruction or ""
    if request.response_mime_type == "application/json":
        text = (text + "\n\n" + JSON_MODE_INSTRUCTION) if text else JSON_MODE_INSTRUCTION
    return text


# -- Codex CLI ---------------------------------------------------------------------------------------------

def codex_status(path: str = "") -> Dict[str, Any]:
    exe = find_cli("codex", path)
    if exe is None:
        return {"installed": False, "signed_in": False, "path": "", "detail": "codex not found: npm install -g @openai/codex"}
    code, text = _quick([str(exe), "login", "status"])
    line = _clean(text.strip().splitlines()[-1] if text.strip() else "", 120)
    signed = code == 0 and "not logged in" not in text.lower()
    return {"installed": True, "signed_in": signed, "path": str(exe), "detail": line or ("signed in" if signed else "not signed in")}


class CodexCliProvider(LLMProvider):
    """Single-turn, tool-less model call through ``codex exec``."""

    def __init__(self, model: str = "", path: str = "", timeout_seconds: float = MIN_TIMEOUT_SECONDS) -> None:
        self._model = (model or "").strip()
        self._path = path or ""
        self._timeout = max(MIN_TIMEOUT_SECONDS, float(timeout_seconds or 0))

    def generate(self, request: LLMRequest) -> LLMResponse:
        return self._ask(_join(_system(request), request.prompt))

    def health_check(self) -> ProviderHealth:
        status = codex_status(self._path)
        if not status["signed_in"]:
            return ProviderHealth(False, self._model or "default", status["detail"])
        try:
            self._ask(PROBE_PROMPT)
        except LLMProviderError as exc:
            return ProviderHealth(False, self._model or "default", str(exc))
        return ProviderHealth(True, self._model or "default")

    def list_models(self) -> Tuple[str, ...]:
        return (self._model,) if self._model else ()

    def _ask(self, prompt: str) -> LLMResponse:
        exe = find_cli("codex", self._path)
        if exe is None:
            raise AgentCliError("Codex CLI not found: npm install -g @openai/codex, then malnex ai login codex")
        workdir = tempfile.mkdtemp(prefix="malnex_codex_")
        try:
            last = os.path.join(workdir, "last.txt")
            args = [str(exe), "exec", "--json", "--color", "never", "--sandbox", "read-only", "--skip-git-repo-check",
                    "--ephemeral", "--ignore-user-config", "--ignore-rules", "-C", workdir, "-o", last,
                    "-c", "web_search=disabled"]
            for feature in CODEX_OFF:
                args += ["--disable", feature]
            if self._model:
                args += ["-m", self._model]
            args.append("-")
            code, out, err = _run(args, prompt.encode("utf-8"), workdir, dict(os.environ), self._timeout, "Codex CLI")
            final = Path(last).read_text(encoding="utf-8", errors="replace") if os.path.isfile(last) else ""
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
        return self._parse(code, out, err, final)

    def _parse(self, code: int, out: bytes, err: bytes, final: str) -> LLMResponse:
        text, usage, model, failure = "", None, self._model or "codex", ""
        for line in out.decode("utf-8", "replace").splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if not isinstance(event, dict):
                continue
            kind = event.get("type")
            item = event.get("item") if isinstance(event.get("item"), dict) else {}
            if kind == "item.completed" and item.get("type") == "agent_message" and isinstance(item.get("text"), str):
                text = item["text"]
            elif kind == "turn.completed" and isinstance(event.get("usage"), dict):
                usage = usage_from(event["usage"], "input_tokens", "output_tokens")
            elif kind in ("turn.failed", "error"):
                detail = event.get("error") if isinstance(event.get("error"), dict) else event
                failure = _clean(detail.get("message") or detail)
            if isinstance(event.get("model"), str):
                model = event["model"][:80]
        text = (final or text).strip()
        if failure and not text:
            if "login" in failure.lower() or "401" in failure or "auth" in failure.lower():
                failure += " - run: malnex ai login codex"
            raise AgentCliError("Codex CLI request failed: " + failure)
        if not text:
            detail = _clean(err.decode("utf-8", "replace")) or "no answer"
            raise AgentCliError("Codex CLI returned no answer (exit {0}): {1}".format(code, detail))
        return LLMResponse(text=text, model=model, finish_reason=None, usage=usage)


# -- Gemini CLI ---------------------------------------------------------------------------------------------

def _gemini_home() -> Path:
    base = os.environ.get("GEMINI_CLI_HOME") or os.environ.get("USERPROFILE") or os.path.expanduser("~")
    return Path(base) / ".gemini"


def gemini_status(path: str = "") -> Dict[str, Any]:
    exe = find_cli("gemini", path)
    if exe is None:
        return {"installed": False, "signed_in": False, "path": "", "detail": "gemini not found: npm install -g @google/gemini-cli"}
    creds = _gemini_home() / "oauth_creds.json"
    if creds.is_file() and creds.stat().st_size > 20:
        return {"installed": True, "signed_in": True, "path": str(exe), "auth": "oauth-personal", "detail": "signed in with Google"}
    if os.environ.get("GEMINI_API_KEY"):
        return {"installed": True, "signed_in": True, "path": str(exe), "auth": "gemini-api-key", "detail": "GEMINI_API_KEY is set"}
    return {"installed": True, "signed_in": False, "path": str(exe), "detail": "not signed in"}


class GeminiCliProvider(LLMProvider):
    """Single-turn, tool-less model call through ``gemini -p``."""

    def __init__(self, model: str = "", path: str = "", timeout_seconds: float = MIN_TIMEOUT_SECONDS) -> None:
        self._model = (model or "").strip()
        self._path = path or ""
        self._timeout = max(MIN_TIMEOUT_SECONDS, float(timeout_seconds or 0))

    def generate(self, request: LLMRequest) -> LLMResponse:
        return self._ask(_join(_system(request), request.prompt))

    def health_check(self) -> ProviderHealth:
        status = gemini_status(self._path)
        if not status["signed_in"]:
            return ProviderHealth(False, self._model or "default", status["detail"])
        try:
            self._ask(PROBE_PROMPT)
        except LLMProviderError as exc:
            return ProviderHealth(False, self._model or "default", str(exc))
        return ProviderHealth(True, self._model or "default")

    def list_models(self) -> Tuple[str, ...]:
        return (self._model,) if self._model else ()

    def _ask(self, prompt: str) -> LLMResponse:
        exe = find_cli("gemini", self._path)
        if exe is None:
            raise AgentCliError("Gemini CLI not found: npm install -g @google/gemini-cli, then malnex ai login gemini_cli")
        status = gemini_status(self._path)
        if not status["signed_in"]:
            # never let a headless run start a sign-in of its own
            raise AgentCliError("Gemini CLI is not signed in: run malnex ai login gemini_cli")
        workdir = tempfile.mkdtemp(prefix="malnex_gemini_")
        try:
            settings = os.path.join(workdir, "system-settings.json")
            with open(settings, "w", encoding="utf-8") as handle:
                json.dump({"tools": {"core": [GEMINI_NO_TOOL]}, "mcp": {"allowed": ["malnex_none"]},
                           "security": {"auth": {"selectedType": status.get("auth", "oauth-personal")}},
                           "telemetry": {"enabled": False}, "general": {"checkpointing": {"enabled": False}}}, handle)
            env = dict(os.environ, GEMINI_CLI_SYSTEM_SETTINGS_PATH=settings, NO_COLOR="1")
            if status.get("auth") == "oauth-personal":
                env["GOOGLE_GENAI_USE_GCA"] = "true"
            args = [str(exe), "-o", "json", "--skip-trust", "-e", "none", "--allowed-mcp-server-names", "malnex_none",
                    "-p", "Answer the request above."]
            if self._model:
                args += ["-m", self._model]
            work = os.path.join(workdir, "work")
            os.mkdir(work)
            code, out, err = _run(args, prompt.encode("utf-8"), work, env, self._timeout, "Gemini CLI")
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
        return self._parse(code, out, err)

    def _parse(self, code: int, out: bytes, err: bytes) -> LLMResponse:
        raw = out.decode("utf-8", "replace").strip()
        data: Any = None
        for text in (raw, err.decode("utf-8", "replace").strip()):   # errors come as JSON on stderr
            start = text.find("{")
            if start < 0:
                continue
            try:
                data = json.loads(text[start:])
                break
            except ValueError:
                data = None
        if not isinstance(data, dict):
            detail = _clean(err.decode("utf-8", "replace")) or _clean(raw) or "no output"
            raise AgentCliError("Gemini CLI returned no JSON result (exit {0}): {1}".format(code, detail))
        error = data.get("error")
        if isinstance(error, dict) and error.get("message"):
            message = _clean(error["message"])
            if "auth" in message.lower() or "login" in message.lower():
                message += " - run: malnex ai login gemini_cli"
            raise AgentCliError("Gemini CLI request failed: " + message)
        text = data.get("response")
        if not isinstance(text, str) or not text.strip():
            raise AgentCliError("Gemini CLI returned an empty answer")
        model, usage = self._model or "gemini", None
        models = (data.get("stats") or {}).get("models") if isinstance(data.get("stats"), dict) else None
        if isinstance(models, dict) and models:
            name, entry = next(iter(models.items()))
            model = str(name)[:80]
            tokens = entry.get("tokens") if isinstance(entry, dict) else None
            if isinstance(tokens, dict):
                usage = usage_from(tokens, "prompt", "candidates") or usage_from(tokens, "input", "candidates")
        return LLMResponse(text=text.strip(), model=model, finish_reason=None, usage=usage)


# -- sign-in, status, sign-out for all three -----------------------------------------------------------------

def status(provider: str, path: str = "") -> Dict[str, Any]:
    if provider == "claude_code":
        from ida_ai_malware_analyst_plugin.llm import claude_code_cli as cc

        found = cc.auth_status(path, refresh=True)
        return {"installed": found.get("installed", False), "signed_in": found.get("signed_in", False),
                "path": found.get("path", ""), "detail": cc.describe_status(found)}
    if provider == "codex":
        return codex_status(path)
    if provider == "gemini_cli":
        return gemini_status(path)
    raise AgentCliError("not a CLI provider: {0} (use one of {1})".format(provider, ", ".join(CLIS)))


def _console(args: List[str], env: Optional[Dict[str, str]] = None, cwd: Optional[str] = None,
             done: Optional[Callable[[], bool]] = None) -> None:
    """Start a sign-in in its own console window and wait until it exits (or ``done()`` holds)."""
    try:
        process = subprocess.Popen(args, env=env, cwd=cwd, creationflags=_flags(new_console=True))
    except OSError as exc:
        raise AgentCliError("Could not start the sign-in: " + _clean(exc))
    deadline = time.monotonic() + SIGN_IN_TIMEOUT_SECONDS
    try:
        while process.poll() is None:
            if done is not None and done():
                time.sleep(2.0)
                break
            if time.monotonic() > deadline:
                raise AgentCliError("sign-in timed out")
            time.sleep(1.0)
    finally:
        _stop(process)


def sign_in(provider: str, path: str = "", device: bool = False) -> Dict[str, Any]:
    """The CLI's own browser sign-in, in a console window of its own."""
    if provider == "claude_code":
        from ida_ai_malware_analyst_plugin.llm import claude_code_cli as cc

        cc.sign_in(path)
        return status(provider, path)
    name = CLIS.get(provider, ("", "", ""))[1]
    if not name:
        raise AgentCliError("not a CLI provider: " + provider)
    exe = find_cli(name, path)
    if exe is None:
        raise AgentCliError(status(provider, path)["detail"])
    if provider == "codex":
        _console([str(exe), "login"] + (["--device-auth"] if device else []))
    else:
        creds = _gemini_home() / "oauth_creds.json"
        before = creds.stat().st_mtime if creds.is_file() else 0.0
        workdir = tempfile.mkdtemp(prefix="malnex_gemini_login_")
        try:
            env = dict(os.environ, GOOGLE_GENAI_USE_GCA="true")
            _console([str(exe), "--skip-trust"], env=env, cwd=workdir,
                     done=lambda: creds.is_file() and creds.stat().st_mtime > before)
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
    found = status(provider, path)
    if not found["signed_in"]:
        raise AgentCliError("sign-in did not complete: " + found["detail"])
    return found


def sign_out(provider: str, path: str = "") -> Dict[str, Any]:
    """Signs the CLI out on this PC (for every use of that CLI, not only malnex)."""
    if provider == "claude_code":
        from ida_ai_malware_analyst_plugin.llm import claude_code_cli as cc

        cc.sign_out(path)
    elif provider == "codex":
        exe = find_cli("codex", path)
        if exe is None:
            raise AgentCliError("Codex CLI not found")
        _quick([str(exe), "logout"])
    elif provider == "gemini_cli":
        for name in ("oauth_creds.json", "google_accounts.json"):
            target = _gemini_home() / name
            if target.is_file():
                target.unlink()
    else:
        raise AgentCliError("not a CLI provider: " + provider)
    return status(provider, path)


def build(provider: str, model: str, path: str, timeout: float) -> LLMProvider:
    if provider == "codex":
        return CodexCliProvider(model, path, timeout)
    if provider == "gemini_cli":
        return GeminiCliProvider(model, path, timeout)
    raise AgentCliError("not a CLI provider: " + provider)
