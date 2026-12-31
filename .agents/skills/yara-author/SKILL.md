---
name: yara-author
description: Build, improve, verify and save YARA family rules with the malnex YARA builder. Use when asked for a YARA rule for a sample or family, for a rule covering several stages, or when a MALWARE case has no family rule.
---

# yara-author

A rule is saved only after it passes the acceptance check (design.md §8). Never write into `families\` by hand: `promote` does it. `build`, `refine` and `verify` can take minutes (clean-file scan): run them in the background.

1. **Draft**: `python -I yara_tool.py build <case>`. The result is in `cases\<sha256>\yara\`. Read its `quality` and `weaknesses`.
2. **Improve** (optional): `python -I yara_tool.py refine <case>` prints the allowed code, strings and the expected plan format. Write a plan and run `python -I yara_tool.py refine <case> --plan <plan.json>`. The engine re-verifies it and keeps the old rule if the plan is worse. Choose only from what was printed: never invent bytes.
3. **Verify**: `python -I yara_tool.py verify <rules.yar> --family <family> --tier <tier>`. `--no-corpus` skips the clean-file scan: use it for quick tries only, never as the final check.
4. **Save the sample's rule**: every rule you write or refine after an analysis goes into `rules\user_rules.yar`:
   `python -I ai_tool.py yara-save <case> <rule.yar>` (append only; author, date, hash, class filled in; compile,
   sample match and clean corpus checked; a duplicate name is refused, and so is a sample that a rule of
   user_rules.yar already matches (the file's own bytes; a payload that matches only once decrypted or unpacked
   still needs a rule for the outer file): add `--also` only when the new rule covers more on purpose, e.g. another stage or variant). Write it in the file's design: `rule
   MAL_<Win32|Win64|MSIL>_<Type>_<SHA8> : malware <tag>`, meta description / classification / malware_type / confidence /
   generalization / note, each `$s`/`$c` with a comment saying where it comes from (function @ address).
5. **Family pack** (optional): `python -I yara_tool.py promote <case or rules.yar> --family <family> --tier <tier> [--sample <sha256>]`. `--approve-new` starts a new family or tier: ask the analyst first.
5. **Coverage**: `python -I yara_tool.py coverage` lists samples and layers no rule covers.

## What makes a rule solid
- Anchor on the author's own code or data: the decoder loop, hash constants, config layout. Wildcard addresses and relocated operands.
- Reject library, runtime, packer-stub and compiler code, common API names, and one-build values such as timestamps, paths and hashes.
- One rule per stage when stages differ. Don't join unrelated stages with a loose `any of them`.
- Require the file type and a sensible size limit.
- One sample proves only that sample. Say how many samples the rule was tested on and which variants are untested.

Fingerprints complement rules for rebuilt code: `python -I fingerprint_tool.py match <case> --leave-out` lists families that share author functions; `fingerprint_tool.py add <case> --family <family> --tier <tier>` stores a confirmed one.

Report the rule file, the samples matched, the clean files scanned, any false positives and the known weaknesses. For an independent check use the `rule-validator` agent.