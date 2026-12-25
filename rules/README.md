# rules

General YARA rules. `setup.bat` downloads them here (source: `engine\install\components.json`); `setup.bat --update-rules`
gets newer ones. A file you changed is kept as `.bak` before it is replaced.

- `user_rules.yar`: your own rules. Only matches from this file and from `families\` count as strong evidence.
- `disabled.txt` (optional): one rule name per line to ignore.
