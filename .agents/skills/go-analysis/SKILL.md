---
name: go-analysis
description: Analyse a Go (golang) sample in a malnex case - buildinfo, module and dependency list, pclntab function names, garble obfuscation, Ghidra Go analysis. Use when facts.json toolchain is go or lang\go.json exists.
---

# go-analysis

Static only. Read `AGENTS.md` first.

1. `lang\go.json`: Go version, main module path, dependencies (path@version), build settings (ldflags, CGO, vcs), function names from pclntab. The main module path and dependency list often name the tool or family outright (offensive frameworks: sliver, merlin, chisel, ligolo, Binject, BananaPhone ...).
2. Garble flagged (randomised package names, no buildinfo): names are not trustworthy; rely on strings decoded by the engine and on behaviour in code.
3. Ghidra 12 recovers Go function names and types itself: in the saved project start with `main.main`, `main.init*` and other `main.*` / non-stdlib packages; skip `runtime.*`, `internal/*`, standard library packages.
4. Go strings are not NUL-terminated (pointer + length): read them from the string table references, not from plain `strings` output. Stack strings and `[]byte` XOR loops are common in Go droppers -> `unpack` skill recipes.
5. Behaviour hints: `os/exec.Command`, `net/http`, `syscall.NewLazyDLL` / `golang.org/x/sys/windows` (direct API use), `crypto/aes`, embedded files (`embed.FS`).

Cite function names/addresses for every finding, tag `[CONFIRMED]`/`[INFERRED]`/`[HYPOTHESIS]`.
