# familydb: function fingerprints

`features.sqlite` holds the fingerprints of known family samples and of background code. It contains no sample bytes. Manage it with `python -I fingerprint_tool.py` (`add`, `background`, `match`, `remove`, `list`).

- Family samples carry a family and a tier. Use only confirmed family names.
- Background entries are clean programs or unrelated samples. A function that also occurs in the background, or in a second family, is ignored when matching. Adding a background sample with `add` replaces its entry.

## Thresholds and what they are based on (measured 2026-12-25)

| Setting | Value | Measurement |
|---|---|---|
| Function match | 0.70 | cliphist functions against 7,027 functions from 47 clean System32 files: none reached even 0.60 |
| Function match under 40 tokens | 0.85 | the only two chance matches at 0.70 or more in 2,807 System32 functions were 25 and 29 tokens long; both also exceed 0.85, so the sample rules below are what stop them |
| Matched functions | at least 3 | clean files had at most 1 chance match each, apart from genuinely shared runtime code |
| Reported share | 10% of either side's author code | unrelated programs reached at most 1% |
| Strong share (weight 30) | 30% and at least 5 functions | vcruntime140 14.27 against 14.42: 87 functions, 50% / 55% |

Same-name functions of two library builds at 0.70: msvcp140 14.42 and 14.50, 73%; sqlite3 in two versions, 56%.

## Limits

- Register swaps, block reordering, removable junk and simple equivalent instructions give an identical fingerprint.
- Junk that cannot be proved useless lowers the score. Stores to unused stack slots before 5% of instructions: 13 of 20 variants still match; 10%: 5 of 20; 20%: none.
- A different optimisation level (`/O1`, `/Od` against `/O2`) does not match. Add a sample of each build instead.
- Constant splitting, control-flow flattening and virtualisation are not undone.
