# Reusable techniques: padded multi-cipher x64 crypters

## Recognise the pattern
- Huge PE (10 MB+) with random 8-letter section names, 4-6 KERNEL32 imports (LoadLibraryW, VirtualAlloc, VirtualProtect), fake version info, and section entropy around 4.3 despite holding a payload. That points to **byte-stuffed padding**: real bytes interleaved with repeating pseudo-word filler.
- Find the stride by autocorrelation on a 200 KB slice: the best period (for example 52 or 81) equals take + skip. Sample the first 200 KB only, because a full scan is slow in pure Python.

## Unpack statically
1. Disassemble the small code section with Capstone, using a resync-on-bad-byte loop because junk bytes break linear sweep. Filter out opaque-predicate noise (`lea rax,[rsp+X]; add eax,imm; mov [rsp+X],eax`) with a regex before reading.
2. Look for a PEB→ImageBase→section-header walk that compares 8 bytes against a stored name. That section is de-stuffed (take N / skip M), XORed with a nearby 16-byte key, and then gets PAGE_EXECUTE_READ (VirtualProtect r8=0x20). Reproduce this in Python to recover the hidden helper code.
3. String decryptors: look for a 12-byte nonce and a 16-byte key stored next to each other, plus S-box/xtime code (`and 0x1b`). Test AES-CTR variants: counter big- or little-endian, start 0 or 1, nonce‖ctr or ctr‖nonce. Known plaintext such as `kernel32`/`advapi32.dll` in UTF-16 confirms the right one quickly.
4. A cipher dispatcher with a jump table selects a cipher per chunk:
   - ChaCha20: 64-byte blocks, 8-word key loop, constants stored XOR-masked (unmask and check for `expand 32-byte k`).
   - SipHash-2-4 CTR: 8-byte keystream = SipHash(key16, nonce8‖le64(ctr)).
   - AES-CTR.
5. A "round-key table" that fails to match AES expansion at the first word with a difference of 0x03 on each word's byte 0 is the schedule starting at round 1. Invert one step (rcon=1) to get the real key, which may double as the XOR mask for nonce and counter.
6. Inline per-character string encoders (`ror(b, i%7+1) ^ (i*mul+add)`): parse every `lea rcx,[rip+X]; call decoderN` pair, read the length from `cmp qword [rsp+0x28], N` and the width from `mov cx, word` vs `mov cl, byte`, and decode in bulk.

## Safety and process
- Do all decoding in Python with `-I` on a copy. Never emulate or run the sample.
- If the Ghidra MCP drops, keep going with Capstone plus scripted RIP-relative target annotation (`; ->target`) and an IAT-address-to-name map for imported calls.
- Rescan every extracted layer with YARA. Commodity crypters often hide stage 2 from signature scans of the outer file.

## Extractor
`python -I families\cliphist\extract_config.py --sample FILE --out FOLDER` (the router does this for you). It is static and reads every
key, nonce, length and address from the code, so a rebuild with new keys still works while the code shape holds.

| Layer | What it is | How the extractor finds it |
|---|---|---|
| loader | padded PE, small visible code section | three calls `lea rdx,src / mov r8d,len / mov r9d,take / mov [rsp+20h],skip / call` |
| hidden helper code | one section, de-stuffed and XORed | its 8-byte name is stored in data; the XOR key is the 16 bytes before that name |
| loader strings | AES-128-CTR (12-byte nonce, 32-bit counter) | the decryptor loads key and nonce by address; calls pass source and length, one wrapper passes them on |
| stage 2 | chunks joined after ChaCha20 / SipHash-CTR / AES-CTR | the cipher id follows each de-stuff call (0 or 1 AES, 2 ChaCha20, 3 SipHash) |
| stage 2 strings | per-character decoders, plus AES-CTR strings in `.strenc` | constants read from each decoder; the AES key is inverted from a schedule stored from round 1 |

## When it stops working
- "no PE header" note: a chunk's cipher id or order changed. Decrypt each chunk alone and look for `MZ` and for zero runs.
- "hidden helper section not opened": the name is no longer stored in clear, or the stride changed. Stage 2 is still recovered, only the loader strings are lost.
- No C2 but strings decoded: the domains moved to another decoder. Look for `lea rcx,src / call` sites the note counts as not decoded.