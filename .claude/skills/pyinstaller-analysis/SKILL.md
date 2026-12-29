---
name: pyinstaller-analysis
description: Analyse a PyInstaller-packed Python sample in a malnex case - CArchive TOC, entry scripts as .pyc, PYZ module list, bundled libraries, encrypted PYZ. Use when facts.json toolchain is pyinstaller or lang\pyinstaller.json exists.
---

# pyinstaller-analysis

Static only. Read `AGENTS.md` first. Never import, unmarshal or run the .pyc files.

1. `lang\pyinstaller.json`: Python version, TOC entries, entry-point scripts (`.py` children when pycdc decompiled them, else `.pyc`), PYZ module names, bundled DLL/pyd names, encryption key note if the PYZ is encrypted.
2. The entry script (not `pyiboot*`/`pyi_rth_*`) holds the logic. Its string constants are in the lang facts; read them first (URLs, webhooks, paths, registry keys).
3. Bundled modules name the capability: pynput/keyboard (keylogger), mss/PIL.ImageGrab (screenshots), browser_cookie3/win32crypt/Cryptodome (browser credential theft), discord/telegram webhook URLs (exfiltration), requests/urllib3 (HTTP), psutil (anti-VM/process listing).
4. Decompiled source: when pycdc is available (`malnex doctor` lists `pycdc`, `pycdas`, `pyinstxtractor`), the engine already
   decompiled each entry script: the child case `<entry>.py` is the source, triaged as a Python script (no `.pyc` child then).
   `lang\pyinstaller.json` -> `facts.tools.decompiled[]` says `ok` or `partial`; for partial output read
   `lang\pyinstaller\<entry>.pycdas.txt` (pycdas disassembly) for the missing functions. pyinstxtractor's output is in
   `lang\pyinstaller\sample.bin_extracted\`; its PYZ modules are only extracted when the bundle's Python equals the engine's
   (`facts.tools.pyz_note`), otherwise use the PYZ module list from the stdlib parser. Without pycdc: the `.pyc` child is
   the entry script; decompiling it is a manual step (pycdc / decompyle3 in the VM) and code-level claims without decompiled
   code are `[INFERRED]`. Never print decompiled source to the console (Defender quarantines it): quote short lines only.
5. PyArmor (`pyarmor_runtime*` / `pytransform` in the bundle, finding "PyArmor-protected Python"): the engine runs the static
   1shot unpacker (engine.lang.pyarmor) on the extraction; `lang\pyinstaller.json` -> `facts.pyarmor` has status and counts, and
   the decrypted `*.1shot.cdc.py` sources replace the armored entry script as child cases (disassembly `*.1shot.das` in
   `lang\pyarmor\out\`). Status `nothing decrypted` / `unavailable`: the code is still armored; report from strings and
   module names only and tag code claims `[INFERRED]`.
6. pycdc incomplete (`partial` in `facts.tools.decompiled[]`, or `# WARNING: Decompyle incomplete` in the source):
   the engine ran pycdas and rebuilt the statements from the disassembly (`pydas`): the child `<entry>.py` is then
   `<entry>.merged.py` = pycdc's part + rebuilt statements (imports, assignments, calls with their constants; control flow
   only as `# if` / `# for` comments). The engine already scanned it for behaviour. Then reconstruct the missing functions
   yourself from `<entry>.pycdas.txt`, one code object at a time:
   - follow each `[Disassembly]` block: `LOAD_*` push, `LOAD_ATTR`/`LOAD_METHOD` = attribute, `CALL n` = call with the n
     values above it, `STORE_*` = assignment, `POP_JUMP_IF_*` / `FOR_ITER` / `JUMP_BACKWARD` = if / loop boundaries (use the
     `(to N)` offsets), `[Exception Table]` = try/except ranges;
   - write the rebuilt function to `cases\<sha256>ieconstructed_<entry>.py` (never run it), with a header comment that it
     is an AI reconstruction from the disassembly;
   - cite the disassembly (offset + instruction, or the exact constant) for every finding; the evidence checker indexes
     `lang\` outputs. Behaviour read from your reconstruction is `[INFERRED]`; constants and call names quoted straight from
     the disassembly are `[CONFIRMED]`.
7. Nested payloads (base64/zlib/marshal blobs in the script): `unpack` skill recipes on the `.pyc` child's layers.

Tag findings `[CONFIRMED]`/`[INFERRED]`/`[HYPOTHESIS]`.
