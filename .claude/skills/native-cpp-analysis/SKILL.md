---
name: native-cpp-analysis
description: Analyse a native C/C++ Windows sample (MSVC or MinGW/GCC) in a malnex case - Rich header, PDB path, RTTI classes, imports, Ghidra code, stack strings and API hashing. Use when facts.json toolchain is msvc or mingw, or a native PE has no more specific toolchain skill.
---

# native-cpp-analysis

Static only. Read `AGENTS.md` first.

## What the engine gives you
- `facts.json`: PE facts, imports, sections, packing, YARA hits; `toolchain` (msvc/mingw with evidence).
- `lang\msvc.json` or `lang\mingw.json`: Rich header (tool versions, tampering flag), PDB path (user folder elided), MinGW/GCC markers, C++ RTTI class names.
- `overview.json` / `ghidra_raw.json` and the saved Ghidra project `cases\<sha256>\ghidra` (name `case`).
- `layers.json`: peeled payloads; `triage.md`: functions with decoder signals.

## Order of work
1. Packed? (`facts.json` packing, high-entropy sections, few imports, `LoadLibrary`/`GetProcAddress` only): use the `unpack` skill first. A packer the engine named (UPX, MPRESS, ...) is usually already peeled in `layers\`.
2. RTTI class names (`lang\msvc.json` / `lang\mingw.json`) name C++ malware modules (e.g. `CKeylogger`, `CSocketClient`): search them in Ghidra and start there.
3. Imports by behaviour group: injection (VirtualAllocEx/WriteProcessMemory/CreateRemoteThread/NtMapViewOfSection/QueueUserAPC), persistence (RegSetValueEx Run keys, CreateService, schtasks strings), network (WinHttp/WinINet/ws2_32), crypto (BCrypt/CryptEncrypt), anti-analysis (IsDebuggerPresent, NtQueryInformationProcess, timing).
4. Few imports but dynamic resolving: API hashing -> `deobfuscate` skill (`ai_tool.py hash`). PEB walking (`fs:[0x30]`/`gs:[0x60]`) is the tell.
5. Strings built on the stack or XOR-encoded: `recipe_tool.py annotate <case>`, then recipes.
6. MinGW builds: `main` is called from `__tmainCRTStartup`; GCC inlines `memcpy`-style loops; ignore `libgcc`/`mingw` runtime functions.
7. MSVC: skip CRT (`__scrt_*`, `_initterm`), start at `main`/`WinMain`/`DllMain` and exported functions (a DLL's exports: check for sideloading - `families\` technique pack `sideload_loader`).

Cite an address for every finding, tag `[CONFIRMED]`/`[INFERRED]`/`[HYPOTHESIS]`.

## Side-loading proxy DLLs (fake dbghelp/version/winmm etc.)
The engine's `code_patterns` step (facts `code_patterns`) flags the whole chain over the call graph: `file_payload_exec`,
`payload_carrier` (`*.png`...), `host_code_patch`, `uac_relaunch`. Confirm each in Ghidra and report it with the address:
1. Exports: several sharing one stub = proxy; name the DLL it impersonates and the legitimate host that loads it.
2. DllMain: anti-sandbox timing, `CreateThread` worker, thread priority.
3. Host patch: `GetModuleHandle(NULL)` -> MZ/PE check -> `AddressOfEntryPoint` -> `VirtualProtect` -> bytes written ->
   `FlushInstructionCache`. Decode the written bytes (e.g. `call Sleep(INFINITE); jmp $` keeps the host alive and idle).
4. Elevation: token check -> `ShellExecute "runas"` relaunch -> `TerminateProcess`.
5. Payload: which file (wildcard, newest/largest), how it is read, the decoder (hex, XOR, base64, RC4...), any staging
   copy written to disk, then alloc -> protect RWX -> call. Write the decoder as a recipe; never run the payload.
6. OLLVM (flattening, opaque predicates on globals): follow the state constants; ignore the always-true branches.
Report the carrier file and staging path as IOCs and name the recovery step (get the host folder, decode the carrier).
