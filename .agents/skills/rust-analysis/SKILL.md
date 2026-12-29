---
name: rust-analysis
description: Analyse a Rust sample in a malnex case - rustc version, crate list, project paths, demangled functions, string obfuscation crates. Use when facts.json toolchain is rust or lang\rust.json exists.
---

# rust-analysis

Static only. Read `AGENTS.md` first.

1. `lang\rust.json`: rustc commit (version), crates with versions from cargo registry paths, project source paths and panic locations. Crate names tell the capability (reqwest/hyper = HTTP, aes/chacha20 = crypto, winapi/windows-sys = direct API, screenshots, sysinfo, obfstr/litcrypt = string obfuscation, memexec = in-memory PE loading, syscall crates = direct syscalls).
2. In Ghidra, demangled names (`_ZN`/`_R` -> `crate::module::fn`): start at the user crate's functions (the crate named in the project path), skip `core::`, `alloc::`, `std::`, and dependency crates unless the behaviour lives there.
3. Rust strings are pointer + length slices; panic messages give source file and line of user code - useful anchors.
4. obfstr/litcrypt: strings are XOR/decoded at use; read the decode loop and write a recipe (`unpack` skill).
5. Large binaries: most code is libraries; report behaviour from the user crate.

Tag findings `[CONFIRMED]`/`[INFERRED]`/`[HYPOTHESIS]` with addresses.
