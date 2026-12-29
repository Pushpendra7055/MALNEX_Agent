---
name: autoit-analysis
description: Analyse a compiled AutoIt (AutoIt3, EA05/EA06) sample in a malnex case - extracted script, FileInstall payloads, obfuscated AutoIt. Use when facts.json toolchain is autoit or lang\autoit.json exists.
---

# autoit-analysis

Static only. Read `AGENTS.md` first. Never run AutoIt or the script.

1. `lang\autoit.json`: AutoIt version, script found / extracted, FileInstall entries. The extracted script (`script.au3`) and FileInstall files are triaged as child cases: read their `verdict.json` and `layers\` (decoded script text).
2. AutoIt malware is mostly a loader: look for `DllCall` (kernel32 VirtualAlloc / CreateProcess / NtUnmapViewOfSection = RunPE), `DllStructCreate` with a big byte string (shellcode/PE), `BinaryToString`, `StringReverse`/`Chr` chains (string obfuscation), `FileInstall` of an encrypted blob plus a key in the script.
3. Decode the payload with a recipe (`unpack` skill) using the key and algorithm visible in the script (often RC4 via `CryptDecrypt` DllCall, XOR, or base64 + compression).
4. Script not extracted (unknown version or protected): say so; the verdict on the stub alone stays INCONCLUSIVE.

Tag findings `[CONFIRMED]`/`[INFERRED]`/`[HYPOTHESIS]`.
