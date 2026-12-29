---
name: vb6-analysis
description: Analyse a Visual Basic 5/6 sample in a malnex case - VB header, project and object (form/module/class) names, p-code vs native, Declare'd APIs. Use when facts.json toolchain is vb6 or lang\vb6.json exists (MSVBVM60.DLL import, VB5! header).
---

# vb6-analysis

Static only. Read `AGENTS.md` first.

1. `lang\vb6.json`: project and exe name, objects (forms, modules, classes), p-code or native, external declares (`Declare Function X Lib "kernel32"`): the declares are the real API surface - VB6 imports only MSVBVM60.
2. P-code: Ghidra shows only the VM stubs; behaviour comes from the declares, strings and object/event names. Say the code itself was not decompiled (no VB p-code decompiler in malnex) unless the evidence is enough; recommend VB Decompiler / P32Dasm to the analyst as a manual step.
3. Native code: start in Ghidra from the event handlers (`Form_Load`, `Timer1_Timer`, `Main`) listed in the object table.
4. Classic VB6 crypter/injector traits: `RtlMoveMemory` + `CallWindowProcA/W` (shellcode run trick), `VirtualAlloc`, `NtUnmapViewOfSection` + `WriteProcessMemory` (process hollowing), large encrypted string or resource (payload -> `unpack` skill).
5. A VB6 stub with an encrypted payload is a loader: the payload decides the family.
6. `SetWindowLong` + `CallWindowProc` + `RtlMoveMemory` together is ordinary VB6 window subclassing (many benign OCX/DLLs): not shellcode on its own.

Tag findings `[CONFIRMED]`/`[INFERRED]`/`[HYPOTHESIS]`.
