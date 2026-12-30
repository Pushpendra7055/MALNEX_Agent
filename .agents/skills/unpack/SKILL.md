---
name: unpack
description: Static unpacking and decryption of a malnex case - find the key or algorithm, write a decode recipe, let the engine run it. Use when a verdict says the payload is not visible, a layer stays high-entropy, or a config or payload must be extracted.
---

# unpack

Static only. You write a recipe; the engine runs it. Never write a decryptor in chat, and never report bytes the engine did not produce. Never run or load an extracted payload.

## Order of work
0. `python -I unpack_tool.py status <case>`: packer, UPX signs, images already unpacked, the child cases, and what the
   gate allows here. UPX (also with renamed sections) is unpacked statically by every triage (`upx -d` on a copy) and the
   image is triaged as a child case (`how: unpacked`, its verdict becomes the parent's); `unpack_tool.py upx <case>` runs
   it by hand.
1. Read `layers.json`: what was peeled, which layers are still high-entropy, `recovered_keys`, and the `de-stuffed` layers. For .NET also read `dotnet\dotnet.json` (`hidden_reason`, resources, payloads).
2. If `families\<family>\SKILL.md` exists for a matched family, follow it.
3. Embedded executables stored as they are: `python -I ai_tool.py carve <case>`.
4. Short buffer that looks like XOR: `python -I ai_tool.py brute <case> <address> <size>`; add `--offset` when the position is a file offset.
5. Otherwise find the decoder: start from the functions with decoder signals in `triage.md`, then follow references to the encrypted blob in Ghidra. Record the algorithm, key, IV, length and any key derivation, each with its address.
6. `python -I recipe_tool.py ops` lists every operation and its arguments. Write the recipe as JSON:

```
{"name": "stage2", "source": {"kind": "offset", "offset": 4096, "size": 512}, "ops": [{"op": "xor", "key_hex": "5a"}]}
```

   Sources: `offset` (file offset; add `"layer": 3` for an offset in a peeled layer), `address` (`"address": "0x401000", "size": 64`), `hex`, `string`, `trailer` (blob described by a trailer at the end of the file: `{"kind": "trailer", "magic": "ODBN0001", "trailer_size": 32, "size_at": 8, "size_width": 8}`, or `offset_at`) and `concat` (pieces joined in order, negative positions count from the end: `{"kind": "concat", "ranges": [{"offset": -41472}, {"offset": 41472, "end": -41472}]}` rebuilds a prepended host). File and layer sources may be up to 32 MiB. Run it:
```
python -I recipe_tool.py run <case> <recipe.json>
```
   A valid output is saved in `layers\` and added to `layers.json`. After a re-run of the triage, `python -I recipe_tool.py merge <case>` puts saved recipe layers back. `python -I ai_tool.py recipe <case> <recipe.json>` runs a recipe on the sample itself (no `layer`) and keeps the output apart in `cases\<sha256>\ai\`: use it for trials.
7. A raw key only: put it in `config\pipeline.json` `peel.keys_hex` with the analyst's agreement and re-run the triage.

## Check the result
A decode counts only when the output has structure: a valid PE header, readable text, a known format. High-entropy output means a wrong key, mode or range. Say so and tag the idea `[HYPOTHESIS]`.

Triage a recovered executable as its own sample with `run_triage.py`.

## When static work is not enough
Say what is missing (key from the network, from the host, from a file not supplied) and stop. A custom packer stub with
no recoverable key is unpacked with `mal_unpack`:
```
python -I unpack_tool.py dynamic <case> --confirm <full sha256> --snapshot-taken
```
It runs the sample, so it starts only with `emulation.enabled` and `dynamic.enabled`, an isolated VM that passes the
gate (`status` lists what is missing) and the analyst's own confirmation: never pass `--confirm` or `--snapshot-taken`
for them. Its PE dumps are registered as unpacked images and the case is triaged again; revert the snapshot afterwards.
`unpack_tool.py emulate <case> --confirm <sha256>` is the Speakeasy emulation under the same gate. Tag their results
`[EMULATED]` or `[DYNAMIC]`.