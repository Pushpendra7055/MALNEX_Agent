# Technique pack: side-loaded DLL loaders

**This is a technique, not a family.** The two tiers share only the idea: a DLL with the export names of a DLL that a trusted program
loads. Their compilers, string protection, payload delivery and code differ. Keep rules, naming and attribution separate per tier.

| | `rust_vmstub` | `xmllite_downloader` |
|---|---|---|
| Built with | Rust, MSVC linker (inferred: internal name, direct ntdll file imports) | MSVC C/C++ |
| Stands in for | nvsmartmax.dll and vulkan-1.dll | xmllite.dll |
| Payload | side-by-side file: own path, extension replaced by `.bin` | downloaded over HTTPS (WinHTTP) |
| Config | none inside the DLL | JSON at the end of the file, XORed |
| Hiding | call targets computed by a small arithmetic VM | rolling-XOR strings, ror13 API hashes |

## Recognise side-loading
- Exports match a known Windows or vendor DLL, but the file is unsigned, small, or has the wrong size or version info.
- All or most exports lead to one or two functions. Real libraries do not do that.
- Always ask for the whole folder: the trusted EXE, the DLL and every data file next to it. A lone DLL may hold no payload.

## rust_vmstub: steps
1. Each export: `mov rax,[slot]`, two 64-bit constants, `lea rcx,bytecode`, `mov edx,steps`, `call vm`, `jmp [rsp-8]`.
2. The VM has 5-byte steps: opcode = byte0 xor byte1, minus a bias; then destination, left and right slot numbers (7 bits each).
   The operators are add, sub, mul, xor, and, or. Evaluate it as arithmetic in Python; do not emulate the sample.
3. The pointer slots in .data are zero on disk. One start-up routine fills them from masked `lea` addresses through the same VM.
4. The loader function takes its own module path, swaps the extension, reads that file, and tries to expand it. The packed form starts
   with 256 big-endian u32 symbol frequencies and a u32 count (0x404 bytes), then a Huffman bit stream. If that fails the bytes are used as they are.
5. Result goes to VirtualAlloc(RW), VirtualProtect(RX), call. So the side file is shellcode, plain or Huffman-packed.

The Huffman decoder is not implemented: no sample of the side file is available, so its tie-breaking and bit order cannot be checked.

## xmllite_downloader: steps
1. Strings: `plain[i] = c[i+1] ^ (c[0] + i*mul + add)`. Byte, wide, indexed-table, record-table and inlined versions share `mul`.
2. API hashes: records of hash, module id, slot number. The algorithm is ror13 over the function name without the terminator.
3. Config: last two bytes = length; before them the JSON, XORed with a 16-byte key from .rdata. The loader also accepts plain JSON, and walks
   back from the end because a signature may follow. Known keys: `u` download URL (also `u2`, `u3`), `g` group, `a` user agent. The rest are switches
   whose meaning is not confirmed.
4. The body hash without overlay is the same for every configured copy, so cluster on it. The overlay is the per-campaign part.

## Pitfalls
- `Global\_MSIExecute` is Windows Installer's own mutex: not an indicator.
- The security-product names are a target list the sample looks for. They do not mean those products are involved.
- ManageEngine / UEMS names point to abuse of a legitimate remote-management agent. Do not flag the vendor's files.
- The packed or missing payload means the final behaviour is not visible: say so in the report.