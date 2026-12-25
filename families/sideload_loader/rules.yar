rule win_sideload_rust_vmstub_w1
{
    meta:
        description = "Side-loaded Rust DLL: export stubs resolved by a 5-byte-step arithmetic VM, runs a side-by-side .bin"
        author = "malnex"
        tier = "rust_vmstub"
        status = "verified"
    strings:
        // movzx r10d,[rcx+rdx] / xor r10b,[rcx+rdx+1] / movzx edi,r10b / add edi,-bias / cmp edi,last
        $vm = { 44 0F B6 14 11 44 32 54 11 01 41 0F B6 FA 83 C7 ?? 83 FF 06 77 ?? 44 0F B6 54 11 02 44 0F B6 5C 11 03 0F B6 74 11 04 }
        // sub rsp,48h / mov rax,[slot] / lea r8,[rsp+20h] / mov [r8],rax / mov rax,key / mov [r8+8],rax
        $stub = { 48 83 EC 48 48 8B 05 ?? ?? ?? ?? 4C 8D 44 24 20 49 89 00 48 B8 ?? ?? ?? ?? ?? ?? ?? ?? 49 89 40 08 48 B8 }
    condition:
        uint16(0) == 0x5A4D and $vm and #stub >= 3
}

rule win_sideload_xmllite_downloader_w1
{
    meta:
        description = "Fake xmllite.dll downloader: rolling-XOR strings and an XORed JSON config appended to the file"
        author = "malnex"
        tier = "xmllite_downloader"
        status = "verified"
    strings:
        // imul ecx,eax,mul / add cl,add / add cl,bl / xor cl,[rdx+r10+1]
        $dec_byte = { 6B C8 ?? 80 C1 ?? 02 CB 42 32 4C 12 01 }
        // imul ecx,eax,mul / add cl,add / add cl,bl / movzx eax,cl / xor ax,[rdx+r10+2]
        $dec_wide = { 6B C8 ?? 80 C1 ?? 02 CB 0F B6 C1 66 42 33 44 12 02 }
        // lea r8,key / mov rax,rcx / and eax,0Fh / mov al,[rax+r8] / xor [rcx+rsi],al
        $cfg_xor = { 4C 8D 05 ?? ?? ?? ?? 48 8B C1 83 E0 0F 42 8A 04 00 30 04 31 }
        $export = "CreateXmlReader" ascii fullword
    condition:
        uint16(0) == 0x5A4D and $export and $cfg_xor and any of ($dec_*)
}
