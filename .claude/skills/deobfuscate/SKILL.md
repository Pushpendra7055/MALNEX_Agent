---
name: deobfuscate
description: Read obfuscated code in a malnex case - API hashing, encoded strings, mixed boolean-arithmetic, opaque predicates, junk code and obfuscated .NET. Use when an investigation is blocked by obfuscation rather than by an encrypted payload.
---

# deobfuscate

Static only. Let local tools do the work, then read what is left.

1. See what the engine already solved: `python -I recipe_tool.py annotate <case>` writes decoded strings and resolved values to `cases\<sha256>\annotations.json`. `--apply` writes them into the case's saved Ghidra project. `--patch` also applies the listed byte patches to that project, never to `sample.bin`; use it only when the analyst agrees.
2. API hashes: `python -I ai_tool.py hash 0x0726774C [--algorithm ror13]`. One match with a known algorithm is `[INFERRED]`. Several constants from the same resolver that all resolve with the same algorithm are `[CONFIRMED]`. No match: read the hash routine and describe it; don't guess the API.
3. Mixed boolean-arithmetic: `python -I ai_tool.py mba "(x ^ y) + 2*(x & y)"`.
4. Encoded strings: write a recipe and run it (see the `unpack` skill).
5. Junk code and opaque predicates: state the constant condition and its address, then follow the live branch. Judge the code by what is left, not by the junk.
6. Flattened control flow: list the state variable, its start value and the block for each state. Report only the order you can prove.
7. .NET: read `dotnet\dotnet.json` first (`obfuscation`, `code_visible`, `hidden_reason`), then the decompiled C# under `dotnet\`. If the method bodies are encrypted, the code is not readable: the verdict stays INCONCLUSIVE until they are recovered.

Obfuscation alone is not malware: commercial protectors use it too. Report what the code does. Cite an address for each finding and tag it `[CONFIRMED]`, `[INFERRED]` or `[HYPOTHESIS]`.