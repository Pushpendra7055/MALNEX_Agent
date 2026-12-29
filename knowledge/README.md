# knowledge\ - what investigations taught the local engine

- `rules\<id>.json`: detection rules (data: markers, API chains, .NET member sets) -> findings before the local verdict.
- `recipes\<id>.json`: decode recipes with a detector -> decoded children, tried on every new case.

Add with `knowledge_tool.py add rules|recipes <entry.json> --case <sha256>`, which verifies the entry (it must fire on
its own case and on no CLEAN case). Only `active` entries run: the analyst activates with `knowledge_tool.py activate <id>`.
Formats: `engine\knowledge\rules.py` and `engine\knowledge\recipes.py`.
