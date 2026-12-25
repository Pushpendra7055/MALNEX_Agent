# rules

General YARA rules. No rule files are kept in git: `setup.bat` downloads the latest ones here, and `malnex rules update`
(or `setup.bat --update-rules`) gets newer ones. Malpedia and YARA-Forge publish new rules every week; `malnex doctor` warns
when the packs are more than a week old.

| File | Source | Notes |
|---|---|---|
| `malpedia_win.yar` | [Malpedia](https://malpedia.caad.fkie.fraunhofer.de/) TLP:WHITE | Windows family rules (win.*) |
| `yaraforge_core.yar` | [YARA-Forge](https://github.com/YARAHQ/yara-forge), latest *core* release | Malpedia's copies and non-Windows rules left out |
| `user_rules.yar`, other `.yar` | [Yara_Repo](https://github.com/Pushpendra7055/Yara_Repo) | a file you changed is kept as `.bak` before it is replaced |

- Every rule is compiled with YARA before a file is replaced, and Malpedia and YARA-Forge rules that hit System32/SysWOW64 files
  are added to `disabled.txt` (`--no-fp-check` skips that step).
- `user_rules.yar` and `families\` hits count as strong evidence. A YARA-Forge malware rule with score >= 80 counts like a
  Malpedia auto-generated rule; YARA-Forge trait and hunting rules (SUSP, INDICATOR, GEN, PUA ...) are reported, never scored alone.
- `disabled.txt` (optional): one rule name per line to ignore.
- Licences: every rule keeps its own (Malpedia: in each rule's meta, mostly DRL 1.1; YARA-Forge: each rule set's notice in the
  file and a `license_url` per rule; Yara_Repo: MIT). Credit Malpedia (Fraunhofer FKIE), YARA HQ and the rule authors.
