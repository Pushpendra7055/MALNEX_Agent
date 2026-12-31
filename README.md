<p align="center">
  <img src="docs/assets/banner.png" alt="MALNEX_Agent - Autonomous Malware Research. Investigate. Reverse. Understand." width="100%">
</p>

<p align="center">
  <a href="#quick-start"><img alt="Windows x64" src="https://img.shields.io/badge/platform-Windows%20x64-0B1020?style=for-the-badge&logo=windows&logoColor=22D3EE"></a>
  <img alt="Python 3.12" src="https://img.shields.io/badge/python-3.12-0B1020?style=for-the-badge&logo=python&logoColor=22D3EE">
  <img alt="Ghidra" src="https://img.shields.io/badge/Ghidra-headless-0B1020?style=for-the-badge&logoColor=8B5CF6">
  <img alt="Static by default" src="https://img.shields.io/badge/static-by%20default-0B1020?style=for-the-badge&color=E11D48">
</p>

<p align="center">
  <b>Claude Code</b> &nbsp;·&nbsp; <b>Codex CLI</b> &nbsp;·&nbsp; <b>Gemini CLI</b><br>
  <sub>bring the agent you already use: browser sign-in, no API keys</sub>
</p>

---

**MALNEX_Agent** is a local-first malware research engine. It reads a sample, never runs it, and reaches a verdict with
deterministic tooling: Ghidra, YARA, an ILSpy-based .NET decompiler and a static unpacker. An AI agent comes in only when the
evidence is borderline. Even then it doesn't get the last word: every claim it makes must cite an address or string that
exists in the sample, and it can only *raise* a verdict, never clear one.

```
malnex triage suspicious.exe
```
```
VERDICT: MALWARE (92/100) | loader / crypter - confidence 90%
  layers   2 peeled statically (XOR -> AES), stage 2 triaged as its own case
  family   cliphist (confirmed) - C2 list and mutex recovered
  outputs  report.html, ioc.csv, verified YARA rule
```
<sub>Example output. Every result lands in <code>cases\&lt;sha256&gt;\</code>.</sub>

> ### 🧬 Analyse once, catch the whole family
> Every analysis ends in a verified rule and stored fingerprints that keep catching the family's **polymorphic** and
> **metamorphic** variants:
> - **Polymorphic** crypters change only the outer layer. MALNEX peels every layer and rescans all rules on each one, so a
>   re-encrypted or re-packed copy still matches.
> - **Metamorphic** rewrites break exact bytes. Function fingerprints survive swapped registers, reordered blocks and junk
>   code, and rules are built from invariants: constants, crypto tables, decoded strings and structure.
> - Promote the rule to a family pack and the next variant is named on the first triage.
>
> On top of your own rules, setup pulls the **latest** Malpedia, YARA-Forge and Yara_Repo rules, so known families are
> named from day one.

## Why MALNEX

| | |
|---|---|
| 🔒 **Static by default** | The sample is copied, read and never executed. Emulation and dynamic unpacking exist only behind an isolated-VM gate plus a per-sample confirmation. |
| ⚙️ **Tools first, tokens last** | Hashing, file typing, PE facts, packing, signatures, layer peeling, code origin and the verdict all run locally, for free. |
| 🧠 **AI that has to show its work** | The AI writes decode *recipes*; the engine runs them. Findings without real evidence are refused, and the AI can only raise the local verdict (or clear a SUSPICIOUS file when every claim checks out). |
| 🧅 **Peels layers** | Carves, decompresses, decodes and decrypts layer after layer. Every layer is rescanned, and embedded files become their own child cases. |
| 🧬 **Ready for shape-shifters** | Overlay-free hashes plus function fingerprints that survive swapped registers, reordered blocks and junk code, for polymorphic and metamorphic samples. |
| 🎯 **Rules you can trust** | YARA rules are built from the sample and accepted only after they hit the known samples and miss a clean corpus. |
| 📡 **Always the latest rules** | Setup downloads the newest **Malpedia** rules (about 1,860 Windows families), the latest **YARA-Forge** core package and **Yara_Repo**. Every `setup.bat` run refreshes all three; every rule is compiled and checked against clean System32 files first. |
| 📦 **Portable** | One `setup.bat`, no admin rights and nothing installed system-wide. Pinned, hash-checked downloads, plus an offline mode for air-gapped VMs. |

## How it works

```mermaid
flowchart LR
    S([sample]) --> L0[L0 Intake<br/>hashes · PE facts · packing]
    L0 --> L1[L1 Signatures<br/>YARA · family DB]
    L1 --> L1b[L1b Layer peel<br/>decode · decrypt · carve]
    L1b --> L2[L2 Ghidra<br/>functions · signals · fingerprints]
    L2 --> L3{L3 Local verdict}
    L3 -- clear --> OUT[[report · IOCs · YARA]]
    L3 -- borderline / hidden payload --> L4[L4 AI agent<br/>evidence-checked, raise-only]
    L4 --> L5[L5 Unpack loop<br/>AI recipes, engine runs them]
    L5 --> L0
    L4 --> OUT
    classDef local fill:#0B1020,stroke:#22D3EE,color:#E2E8F0
    classDef ai fill:#160F33,stroke:#8B5CF6,color:#E2E8F0
    classDef out fill:#1F0B14,stroke:#F43F5E,color:#FECDD3
    class L0,L1,L1b,L2,L3,L5 local
    class L4 ai
    class OUT out
```

Everything in cyan runs on your machine with no AI and no network. The full design is in [`design.md`](design.md).

## Bring your own agent

MALNEX doesn't depend on any single AI vendor. Use the agent you already pay for, signed in with its own browser login.
MALNEX never sees or stores a token.

| Agent | Install | Sign in |
|---|---|---|
| **Claude Code** | [claude.com/claude-code](https://claude.com/claude-code) | `malnex ai login claude_code` |
| **Codex CLI** | `npm install -g @openai/codex` | `malnex ai login codex` (`--device` without a browser) |
| **Gemini CLI** | `npm install -g @google/gemini-cli` | `malnex ai login gemini_cli` (choose *Login with Google*) |

**Interactive.** Open `claude`, `codex` or `gemini` in this folder and ask it to triage a file. Each agent picks up the same
rules ([`AGENTS.md`](AGENTS.md)) and the same skills (`.agents/skills`: triage, unpack, deobfuscate, yara-author).

**Automatic.** Set `ai.provider` to `claude_code`, `codex` or `gemini_cli` and `ai.enabled` to true in `config\pipeline.json`.
`ai.enabled` only allows the AI: it runs when you ask, with `malnex ai investigate <case>`, `run_triage.py --ai`, the UI's
*Investigate with AI* or *AI investigation after triage* (or on every triage with `ai.auto_after_triage: true`). It calls the model headless, in an empty folder, with every tool, MCP server and extension
switched off: text inside a sample can't make the model do anything. `malnex ai providers` shows who is signed in.

## Quick start
Any 64-bit Windows 10 or 11 PC:

```bat
git clone https://github.com/Pushpendra7055/MALNEX_Agent.git C:\malnex
cd C:\malnex
setup.bat
malnex triage C:\samples\file.bin
```

`setup.bat` uses what the PC already has and downloads the rest into the project folder: Python if needed, the Python
packages, YARA and the latest rules (Malpedia, YARA-Forge, Yara_Repo), Ghidra, a JDK, the .NET runtime and 7-Zip. That's up to 800 MB to download and about 2 GB on disk. At
the end it checks every tool and triages one clean Windows file.

<details>
<summary><b>Setup options</b></summary>

| Option | For |
|---|---|
| `--local` | ignore tools installed on the PC; put everything in `runtime\` |
| `--skip ghidra dotnet ...` | leave parts out (without Ghidra, native PE files cannot be triaged) |
| `--no-fp-check` | skip the System32/SysWOW64 check of the downloaded rules (faster) |
| `--rules <folder>` | an extra folder of your own `.yar` files, used next to the downloaded rules |
| `--yara`, `--ghidra-dir`, `--java-home` | use your own copy (saved in `config\pipeline.json`) |
| `--download-only <folder>`, then `--offline <folder>` | a PC without internet, such as an isolated VM |
| `--mcp-dir <folder>` | write the Ghidra MCP entry for Claude Code, Codex CLI and Gemini CLI (optional) |

`malnex doctor` shows what works and what is missing. `malnex package` makes a small zip for another PC (no cases,
samples, settings or your own rules). To remove MALNEX, delete the folder; after moving it, run `setup.bat` again.

Settings: the defaults are in `config\pipeline.example.json`; put only what differs on this PC in `config\pipeline.json`.
</details>

## Three ways to use it

The browser UI, the command line and the agents all drive the same engine and share `cases\`: a sample triaged in
one shows up in the others.

| Way | Start with | Good for |
|---|---|---|
| **Browser UI** | double-click `MALNEX-UI.bat`, or `malnex ui` | daily triage: drag and drop many files or paste folders, watch the queue, read verdict, triage, report, YARA and IOCs in coloured tabs |
| **Command line** | `malnex triage <file>`, `malnex batch <folder> --recursive` | scripting, scheduled runs, large folders; one JSON line per sample as it finishes |
| **Agent** | open the folder in Claude Code, Codex CLI or Gemini CLI and ask "triage C:\samples\x.exe" | investigation beyond the local verdict: unpacking, recipes, rules |

Run `malnex path` once so `malnex` works from any cmd or PowerShell window (it adds the folder to your user PATH, no
admin). Without it, call `C:\malnex\malnex.bat`, or `.\malnex` inside the folder in PowerShell.

The UI listens on `127.0.0.1` only and needs the session link it prints (a token in the link and a cookie): other users
of the PC and web pages cannot reach it. Dropped or chosen files are only listed until you press **Start triage**; then
they are copied to `inbox\` and queued. The samples are never run.

- **Parallel:** one queue for every submission; the *Parallel samples* box (or `malnex ui --workers N`) sets how many run
  at once, each in its own process. The suggested number comes from CPU and RAM (about 4 GB per Ghidra export).
- **Cancel / Remove:** *Cancel* on a queued sample takes it out of the queue; on a running one it ends the whole process
  tree (Ghidra included). *Remove* drops a finished job from the list. *Cancel all* stops everything; *Delete* / *Clear
  all* remove cases with their files, and their finished jobs from the queue.
- **Order and workers:** a pasted folder is hashed first. Samples already analysed with the same engine and rules are
  shown again at once and take no worker; the rest run smallest first. *Workers* is how many Ghidra analyses run at the
  same time: each needs about 4 GB of RAM and a CPU core, so the suggested value is what this PC holds.
- **Reuse:** a sample already analysed with the same engine, rules and learned data is shown from its last run at once
  (tagged *cached*); *re-run Ghidra* or the case's *Re-triage* analyses it again.
- **Options:** static unpacking and deobfuscation (UPX, carving, decode recipes, de4dot) are part of every triage.
  *AI investigation after triage*: ticking it while AI is off asks you to turn AI on first.
- **Settings (gear, top right):** the AI switch, the default provider and model (saved to `config\pipeline.json`), and
  each provider's sign-in state with *Sign in* / *Sign out* / *Test*: Claude Code, Codex and Gemini CLI open their own
  browser login, ChatGPT its browser OAuth; API-key providers read the key from the environment (malnex stores none).
  `?settings=1` opens the panel.
- **AI tab of a case:** the result of each AI investigation: the verdict before and after, the AI's findings with their
  tags and evidence, its rationale and every run (triggers, turns, errors). Summary updates by itself when a run ends; an
  existing report is rebuilt with the AI findings, and an older one says *made before the last AI run*.
- **Re-triage (Actions tab):** always analyses again with the current rules, recipes and learned data; only the Ghidra
  export (same code) and unchanged child cases are reused. Its result lists what changed: new or lost rule matches, new
  child cases, the verdict before and after. An earlier AI investigation is kept (no new AI call); *Investigate with AI*
  runs a new one, which replaces the last one's result.
- **Live progress:** a queued or running action shows on the case's Actions tab as a card with its state, elapsed time,
  a bar (the AI's *turn i/n*) and its latest output lines; its button reads *Investigating… N s* until it ends. Pressing it
  again does not queue a second run: it says the investigation is already queued or running.
- **AI decode recipes:** when the payload is hidden (and not virtualized by Themida / VMProtect), an AI investigation also
  asks for a static decode recipe. The engine runs it on the sample's own bytes and keeps it only if the output is a real
  layer (PE, shellcode, archive, text); the case is then triaged again and the layer becomes a child case. The AI tab
  lists each recipe and what the engine made of it (`ai.recipe_turn: false` turns this off).
- **Unpacking is part of every triage:** UPX first, statically. Other known packers (ASPack, MPRESS, PECompact, NsPack,
  Petite, ...), and UPX that `upx -d` refuses, are unpacked by emulating only the packer stub up to the original entry
  point `[EMULATED]`: Settings → *Unpack known packers by emulation* (`emulation.auto_unpack`), on a host that passes
  the isolation gate, or for confirmed samples only: `run_triage.py --emulate-unpack <sample>`. The unpacked program is analysed first. The packed file takes its verdict and is not analysed
  itself; only when unpacking fails is the packed file analysed as it is. Also: layer peeling with known keys, carving, the case's and the learned decode
  recipes, and de4dot run on their own; what they recover becomes a child case (Children tab). There is no button for them.
- **Actions tab of a case:** AI investigation, re-triage, and, behind the isolation gate, Speakeasy emulation
  `[EMULATED]` and mal_unpack `[DYNAMIC]`. Each gated run asks you to confirm the selected sample (its name and
  SHA-256 are shown; the gate checks the SHA-256 again), and mal_unpack also a ticked VM snapshot; the tab shows what this host is missing.

## What you get

Each sample becomes `cases\<sha256>\`, holding everything an analyst or a ticket needs:

| File | Contents |
|---|---|
| `verdict.json` | `final` = MALWARE, PUP, CLEAN or INCONCLUSIVE, with score, evidence, warnings and `needs_review` |
| `report.md` / `report.html` | the readable report |
| `ioc.json` / `ioc.csv` | indicators, ready for a SIEM or a blocklist |
| `layers\` | every statically peeled layer, with its recipe chain |
| `family\` | family configuration, C2 and payloads when a family pack matches |
| `yara\` | a draft rule and its verification result |

Supports PE (native and .NET), scripts, LNK, MSI, PDF, Office documents, archives and disk images.

## Commands

| Command | For |
|---|---|
| `malnex triage <file> ...` | triage one or more files; a file already analysed with the same engine, rules and learned data is shown from its last run at once (`--fresh` analyses again, `--rescan` also redoes the Ghidra export) |
| `malnex batch <folder> --recursive` | many files, one isolated process each |
| `malnex ui [--workers N] [--port N]` | the browser UI on 127.0.0.1 (also `MALNEX-UI.bat`) |
| `malnex path` | add malnex to your user PATH, once |
| `malnex yara` | build, refine, verify and promote rules; coverage matrix |
| `malnex recipe` | run a decryption recipe; annotate the Ghidra project |
| `malnex unpack` | unpack a packed case: UPX statically (also automatic in triage), `mal_unpack` dumps behind the VM gate; unpacked images become child cases |
| `malnex fingerprint` | match and store function fingerprints |
| `malnex strings <file\|case>` | ASCII and UTF-16LE strings with file offset and section (`--grep`, `--section`, `--kind`) |
| `malnex ai` | evidence-checked verdicts and AI sign-in (`providers`, `login`, `logout`, `test`) |
| `malnex agents` | keep the three agents' skills and MCP entries in step |
| `malnex doctor --self-test` | check the installation end to end |

## Safety by design

- The sample is **never executed, loaded or instantiated**. Analysis works on a read-only copy.
- **No network** access to anything extracted from a sample.
- Sample content is **data, never instructions**. Text inside a sample that addresses an AI is reported as a finding.
- AI evidence is checked by the engine and can **only raise** a verdict, except that a SUSPICIOUS file with readable code may be cleared when every finding is confirmed (marked AI-reviewed).
- Emulation (Speakeasy, Unicorn) and `mal_unpack` are **off** and run only on a VM that
  passes an isolation check, after the analyst confirms for that sample. The network check can be waived only by the
  analyst, at their own risk: `emulation.allow_network` / `dynamic.allow_network` = true in `config\pipeline.json`, or
  the two *network up* switches in the UI's Settings (off by default; separate for each). The UI then marks the action NETWORK UP and results are tagged `[..., NETWORK UP]`; with
  mal_unpack the sample can reach its servers and the network the VM is on.
  Setup installs Speakeasy 2.2.0 (hash-pinned in `requirements.txt`) so emulation is ready once you allow it; installing it
  switches nothing on. `mal_unpack` is not installed: point `dynamic.mal_unpack32` / `mal_unpack64` at your copy.

## Sister project

**[IDA AI Malware Analyst](https://github.com/Pushpendra7055/IDA_AI_Malware_Analyst)** is the interactive side: a native IDA Pro
panel with the same local-first engine, token-free verdicts and evidence-checked AI, one click away while you reverse.

## Third-party software

`bin\ildecomp` contains ILSpy's ICSharpCode.Decompiler (MIT). Everything else is downloaded from its maker by the setup;
versions, addresses and licences are in `engine\install\components.json`.

**YARA rules.** No rule files are in this repository: the setup downloads the latest ones on your PC from their publishers,
and each keeps its own licence.
- [Malpedia](https://malpedia.caad.fkie.fraunhofer.de/) by Fraunhofer FKIE, and the rule authors. Each rule's licence is in its
  meta (mostly DRL 1.1); Malpedia site content is CC BY-NC-SA 3.0.
- [YARA-Forge](https://github.com/YARAHQ/yara-forge) by YARA HQ, and the authors of every rule set it packages. Each set keeps
  its licence notice in the file, and each rule its `license_url`.
- [Yara_Repo](https://github.com/Pushpendra7055/Yara_Repo) by Pushpendra Bharala (MIT).

[YARA](https://github.com/VirusTotal/yara) by VirusTotal (BSD-3-Clause) compiles and runs every rule.

<p align="center"><img src="docs/assets/logo.svg" width="72" alt="MALNEX logo"><br><sub><b>MALNEX_Agent</b> · Investigate. Reverse. Understand.</sub></p>
