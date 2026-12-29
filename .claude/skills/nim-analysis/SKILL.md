---
name: nim-analysis
description: Analyse a Nim-compiled sample in a malnex case - Nim module names, winim/offensive Nim traits, NimMain entry. Use when facts.json toolchain is nim or lang\nim.json exists.
---

# nim-analysis

Static only. Read `AGENTS.md` first.

1. `lang\nim.json`: Nim modules (`@m...nim` names), runtime markers, library hints (winim = direct Windows API, nimcrypto, OffensiveNim-style shellcode loaders).
2. In Ghidra start at `NimMain` -> `NimMainModule` -> `*Init000` of the user module (named after the source file); skip `system`, `stdlib_*`, `fatal`, `io` modules.
3. Nim strings are `NimStringDesc` (length, capacity, data): constants appear as length-prefixed records.
4. Typical Nim malware: shellcode loader (VirtualAlloc/VirtualProtect/CreateThread or syscalls via winim), encrypted shellcode blob with AES/XOR key next to it -> `unpack` skill recipe.

Tag findings `[CONFIRMED]`/`[INFERRED]`/`[HYPOTHESIS]`.
