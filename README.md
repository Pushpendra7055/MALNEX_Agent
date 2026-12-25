# MALNEX_Agent
**Autonomous Malware Research**

*Investigate. Reverse. Understand.*

Local-first malware intelligence powered by deterministic analysis, reverse engineering and AI-assisted investigation.

`LOCAL-FIRST` • `TOOL-DRIVEN` • `AI-ASSISTED`

Everything is static by default: the sample is read, never run.

| Engine | Use |
|---|---|
| Ghidra | decompiler overview, functions, imports and strings of native code |
| YARA | family and technique rules; building, checking and refining new rules |
| ILSpy decompiler | .NET metadata, IL and C# view |
| Local engine | layer peeling, deobfuscation, function fingerprints, family packs, verdict, reports, IOCs |
| MalUnpack, Speakeasy | optional, off, only on an isolated VM (not installed by the setup) |
| AI agents | optional, off by default; may only raise a verdict, with checked evidence |

Design and current status: `design.md` (§13). Safety rules: `AGENTS.md` (read by Claude Code, Codex CLI and Gemini CLI).

## Setup (any 64-bit Windows 10 / 11 PC)
Unzip to a short path such as `C:\malnex` and run:
```
setup.bat
```
It uses what the PC already has and downloads the rest into this folder: Python (if needed), the Python packages, YARA, the YARA
rules, Ghidra, a JDK, the .NET runtime and 7-Zip. Up to 800 MB to download and about 2 GB on disk. No administrator rights,
nothing is installed system-wide, downloads are hash-checked, and running it again continues where it stopped. At the end it
checks everything and triages one clean Windows file.

| Option | For |
|---|---|
| `--local` | ignore tools installed on the PC, put everything in `runtime\` |
| `--skip ghidra dotnet ...` | leave parts out (without Ghidra, native PE files cannot be triaged) |
| `--update-rules` | get the newest YARA rules |
| `--rules <folder>`, `--yara`, `--ghidra-dir`, `--java-home` | use your own copy (saved in `config\pipeline.json`) |
| `--download-only <folder>`, then `--offline <folder>` | a PC without internet, such as an isolated VM |
| `--mcp-dir <folder>` | write the Ghidra MCP entry for Claude Code, Codex CLI and Gemini CLI (optional) |

`malnex doctor` shows what works and what is missing. `malnex package` makes the zip for another PC (about 4 MB, no cases,
samples, settings or your own rules; `--with-user-rules` adds `rules\user_rules.yar`). To remove malnex, delete the folder.
After moving the folder, run `setup.bat` again.

Settings: defaults are in `config\pipeline.example.json`; put only what differs on this PC in `config\pipeline.json`.
`ai.enabled`, `emulation.enabled` and `dynamic.enabled` are off. Leave the last two off on an analyst PC: they are for an
isolated VM only, and the setup never installs their tools (Speakeasy, mal_unpack).

## Use
```
malnex triage <file> [<file> ...]      PE, .NET, scripts, documents, archives
malnex batch <folder> --recursive      many files, one process each
```
Run it from the project folder; in PowerShell type `.\malnex`. Results go to `cases\<sha256>\`: `verdict.json` (`final` is MALWARE, PUP, CLEAN or INCONCLUSIVE), `triage.md`, `report.md`,
`report.html`, `ioc.json`, `ioc.csv`, `yara\`, `layers\`, `family\`.

| Command | For |
|---|---|
| `malnex yara` | build, refine, verify and promote rules; coverage matrix |
| `malnex recipe` | run a decryption recipe; annotate the Ghidra project |
| `malnex fingerprint` | match and store function fingerprints |
| `malnex ai` | engine tools, verdict check, AI sign-in (`providers`, `login`, `logout`, `test`) |
| `malnex agents` | keep the skills of the three agents in step (`sync`, `check`, `mcp`) |

## AI agents: Claude Code, Codex CLI or Gemini CLI
malnex works with any of the three, signed in with the agent's own browser login. No API key and no token is stored by malnex.

| Agent | Install | Sign in |
|---|---|---|
| Claude Code | https://claude.com/claude-code | `malnex ai login claude_code` (claude.ai plan or Console) |
| Codex CLI | `npm install -g @openai/codex` | `malnex ai login codex` (ChatGPT plan; `--device` on a PC without a browser) |
| Gemini CLI | `npm install -g @google/gemini-cli` | `malnex ai login gemini_cli` (choose "Login with Google") |

`malnex ai providers` shows which are signed in, `malnex ai test <provider>` sends one tiny prompt.

Two ways to use them:
- **Interactive**: open the agent in this folder (`claude`, `codex` or `gemini`). It reads `AGENTS.md` (Claude Code through
  `CLAUDE.md`, Gemini through `GEMINI.md`) and the skills in `.agents\skills\` (Claude Code: its copy in `.claude\skills\`).
  Ask it to triage a file; it runs the engine and submits its conclusion with `malnex ai verdict <case> <reply.json> --agent codex`.
- **Engine calls the model** (`malnex ai investigate <case>`): set `ai.provider` to `claude_code`, `codex` or `gemini_cli` and
  `ai.enabled` to true in `config\pipeline.json` (`ai.models` picks a model per provider, `ai.cli_paths` a CLI that is not on
  PATH). Each request runs the CLI headless, in an empty folder, with every tool, MCP server and extension off: the model can
  only answer with text. `--provider` overrides the setting for one run. `chatgpt` (browser) and `gemini`, `openai`, `claude`
  (API key) still work too.

## Check an installation
`malnex doctor --self-test` checks every tool and triages one clean Windows file.

## Third-party software
`bin\ildecomp` contains ILSpy's ICSharpCode.Decompiler (MIT). Everything else is downloaded from its maker by the setup;
versions, addresses and licences are in `engine\install\components.json`.
