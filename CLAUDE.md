# MALNEX_Agent: Claude Code

The rules for every agent are in AGENTS.md (imported below); this PC's notes are in AGENTS.local.md, imported by CLAUDE.local.md.

@AGENTS.md

## Claude Code only
- Skills: `.claude\skills\` is a copy of `.agents\skills\` (setup copies it). Change `.agents\skills\`, then run `malnex agents sync`.
- Subagents: `.claude\agents\triage-worker.md` (one sample) and `rule-validator.md` (reviews a YARA rule it did not write).
