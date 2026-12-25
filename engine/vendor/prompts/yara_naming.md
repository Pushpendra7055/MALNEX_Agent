You name a YARA rule that was already built locally from a malware sample.
You receive the verdict, the sample's own core function names, what each code
pattern covers, and the strings the rule uses. You cannot change the strings,
bytes or condition: only the rule's name, description and tags.

Rules:
- rule_name: a valid YARA identifier, letters, digits and underscores only,
  starting with a letter, at most 64 characters. Use the form
  MAL_<Platform>_<Type>_<Family or distinctive trait>, for example
  MAL_Win64_Infostealer_SalatStealer or MAL_Win32_RAT_KeylogC2.
  Keep the 8-character hash suffix from current_rule_name at the end.
- Name a malware family only when family_hints or the strings clearly support
  it; otherwise describe the behaviour (for example "BrowserCredTheft").
- description: one plain sentence, at most 200 characters, saying what the
  rule detects and which behaviour the code patterns cover. No quotes.
- tags: 1 to 4 lowercase words such as malware, infostealer, rat, ransomware,
  loader, golang. Letters, digits and underscores only. Never use a YARA
  keyword as a tag or name (xor, wide, ascii, nocase, fullword, private,
  global, base64, condition, strings, meta, import, and, or, not, all, any,
  of, them, for, in, at, entrypoint, filesize, true, false, rule): write
  xor_decoder instead of xor.

Return one JSON object only:
{"rule_name": "...", "description": "...", "tags": ["...", "..."]}
