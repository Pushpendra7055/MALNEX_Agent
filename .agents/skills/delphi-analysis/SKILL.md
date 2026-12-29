---
name: delphi-analysis
description: Analyse a Delphi / C++Builder sample in a malnex case - DFM forms (TPF0), event handlers, units, Delphi RTL. Use when facts.json toolchain is delphi or lang\delphi.json exists.
---

# delphi-analysis

Static only. Read `AGENTS.md` first.

1. `lang\delphi.json`: forms (class, components, event handler names such as `Timer1Timer`, `FormCreate`), string properties (URLs, captions), unit list (PACKAGEINFO), compiler version hints.
2. Behaviour starts in event handlers: `FormCreate`, `FormShow`, timers (`TTimer.OnTimer`), and the project's `initialization` sections. Find the handler by name in Ghidra (IDR-style symbol recovery: Ghidra labels VMT and RTTI names for Delphi; search the handler string to reach its method table).
3. Delphi strings: `UnicodeString`/`AnsiString` with a length prefix at -4 and refcount at -8; constants live near the code that uses them.
4. Known Delphi malware traits: unit names of TIdHTTP (Indy) for network, `TRegistry` for persistence, `ShellExecute`, Delphi-built loaders with a resource payload (check `layers.json` and RCDATA resources).
5. Ignore the large RTL/VCL (`System`, `SysUtils`, `Classes`, `Vcl.*`) unless the call path leads there from a handler.

Tag findings `[CONFIRMED]`/`[INFERRED]`/`[HYPOTHESIS]` with addresses.
