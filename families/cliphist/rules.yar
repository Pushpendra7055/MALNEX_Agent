/*
   Family  : unnamed x64 crypter/loader ("cliphist.exe / Fourth Coffee") -> C2 bot (fake taskhostw.exe)
   Samples : 805DEB9A09DB2E96CDB4AB4186EFC881  sha256 83dc6a0d229fd0f67c6cc6a1ab48d6a527d28d24f0c84457831cb6919dca0b5c
             8EC27B6FCE7423CC17385CBB77191DDD  sha256 9a47200ee60d230e8ebf5e4ede44784072cd17ddc8a62b7870cb350043e2ae96
             (identical PE body; only the random overlay differs -> hash busting)
   Stage 2 : sha256 87548172dd685a261bed2a15b8c2d924c2459359e33a3c7c6bfd11c9b443ea13
   Source  : static analysis, Tools\Analysis\805DEB9A09DB2E96CDB4AB4186EFC881_analysis\report.md
   Date    : 2026-12-24

   Rule 1 : the loader (both samples, any overlay) + rebuilds with new keys / section names.
   Rule 2 : the decrypted stage 2 bot dropped to C:\ProgramData\<random>.exe.
*/

import "pe"

rule win_cliphist_w1
{
    meta:
        tier        = "build"
        description = "x64 crypter/loader posing as cliphist.exe (Fourth Coffee): self-decrypting section, AES/ChaCha/XOR stage-2 drop, UAC bypass, Defender exclusions"
        author      = "MALNEX_Agent"
        date        = "2026-12-24"
        hash1       = "83dc6a0d229fd0f67c6cc6a1ab48d6a527d28d24f0c84457831cb6919dca0b5c"
        hash2       = "9a47200ee60d230e8ebf5e4ede44784072cd17ddc8a62b7870cb350043e2ae96"
        confidence  = "high"

    strings:
        // build-specific crypto material
        $k_xor     = { 33 F3 49 6E 39 BE 57 B4 28 01 76 66 15 9F AA 22 }   // section XOR key
        $k_aes     = { A5 BB F2 DA DD 74 08 49 04 FC C8 0D 6D FC 17 5D }   // AES-128-CTR key
        $k_nonce   = { 44 58 E7 A6 AE 85 18 B1 8E A5 CE 93 }               // AES nonce
        $k_marker  = { BA 13 6E B6 A6 D4 D2 D1 42 BA E4 73 34 16 69 DE }   // enc "VHUZVNHG"
        // code
        $c_entry   = { 56 48 81 EC A0 03 00 00 48 8D 44 24 24 35 07 55 AE 3E 89 44 24 24 }
        $c_mba     = { 44 89 CA 83 F2 FF 45 89 C3 41 83 F3 FF 44 89 D6 83 F6 FF 44 21 D2 41 21 F1 44 09 CA 45 21 D3 41 21 F0 45 09 C3 44 31 DA }
        // ChaCha20 constant hidden with a single-byte XOR (0xB4 in this build; any key for rebuilds)
        $chacha_x  = "expand 32-byte k" xor(0x01-0xff)
        // artefacts
        $sec       = "ujdethkj" ascii
        $filler    = "wfwaqs lvhmemga kqynfyg uwhphliv fgieau" ascii
        $v1        = "Fourth Coffee" wide
        $v2        = "cliphist.exe" wide
        $v3        = "Preview Handler Host" wide

    condition:
        uint16(0) == 0x5A4D and pe.is_64bit() and
        (
            // this build, any overlay
            3 of ($k_*, $c_*)
            or ( 1 of ($k_*, $c_*) and ($sec or 2 of ($v*)) and #filler > 1000 )
            // rebuilds: same structure, new keys / section names
            or (
                filesize > 5MB and
                pe.number_of_imports <= 10 and
                pe.imports("KERNEL32.dll", "VirtualProtect") and
                pe.imports("KERNEL32.dll", "VirtualAlloc") and
                pe.imports("KERNEL32.dll", "LoadLibraryW") and
                not pe.imports("KERNEL32.dll", "GetProcAddress") and
                for 3 i in (0 .. pe.number_of_sections - 1) : ( pe.sections[i].name matches /^[a-z]{8}$/ ) and
                for any i in (0 .. pe.number_of_sections - 1) : ( pe.sections[i].raw_data_size > 5000000 ) and
                ( $chacha_x or $c_mba or $v1 )
            )
        )
}

rule win_cliphist_w2
{
    meta:
        tier        = "stage2"
        description = "Stage 2 C2 bot decrypted by the cliphist loader (fake taskhostw.exe): ror(i%7+1)^(13i+0xB3) string decoder, encoded C2 domains/mutex, chunked tasking, CMSTPLUA UAC bypass, NtRaiseHardError BSOD"
        author      = "MALNEX_Agent"
        date        = "2026-12-24"
        hash1       = "87548172dd685a261bed2a15b8c2d924c2459359e33a3c7c6bfd11c9b443ea13"
        confidence  = "high"

    strings:
        // code: string decoder (ror by i%7+1, XOR (13*i+0xB3)), forced BSOD
        $c_dec  = { B9 07 00 00 00 31 D2 48 F7 F1 48 89 D1 48 83 C1 01 41 D3 E8 [6-12] B9 07 00 00 00 31 D2 48 F7 F1 48 83 C2 01 B9 08 00 00 00 48 29 D1 41 D3 E1 45 09 C8 }
        $c_key  = { 0F B6 C0 6B C0 0D 05 B3 00 00 00 25 FF 00 00 00 }
        $c_bsod = { B9 20 04 00 C0 31 D2 45 31 C0 45 31 C9 C7 44 24 20 06 00 00 00 }
        // encoded config
        $e_c2_1 = { BD 00 BE 00 15 00 5B 00 11 00 E6 00 37 00 C2 00 D1 00 3A 00 A5 00 A5 00 08 00 16 00 34 00 61 00 07 00 6E 00 }  // moooooooooooops.cv
        $e_c2_2 = { B5 00 BA 00 CD 00 FB 00 71 00 67 00 B5 00 40 00 E1 00 F2 00 }  // intelij.cv
        $e_c2_3 = { BD 00 CE 00 25 00 9B 00 50 00 A6 00 BA 00 D6 00 A5 00 DA 00 05 00 06 00 4E 00 9A 00 14 00 4C 00 6D 00 3F 00 5E 00 F1 00 }  // msicenterservice.com
        $e_c2_4 = { BD 00 BE 00 ED 00 9A 00 39 00 20 00 37 00 }  // mops.to
        $e_mtx  = { E9 B2 15 8B D0 26 AE B8 B9 32 14 65 88 9C 56 10 67 BF 1F 36 7B 41 8A }  // Global\RuntimeBrokerAds
        // plaintext
        $s1 = "%s_%s_tempchunk_%d" ascii
        $s2 = "%s_%s_chunk_%d" ascii
        $s3 = "%s_%s_chunk_" ascii
        $u1 = "{3E5FC7F9-9A51-4367-9063-A120244FBEC7}" wide
        $u2 = "Elevation:Administrator!new:" wide
        $v1 = "Microsoft Runtime Service" wide
        $v2 = "taskhostw.exe" wide
        $v3 = "2.8.19516.746" wide

    condition:
        uint16(0) == 0x5A4D and pe.is_64bit() and filesize < 3MB and
        (
            ( $c_dec and $c_key and ($c_bsod or 1 of ($e_*)) )
            or 2 of ($e_*)
            or ( 1 of ($c_*) and 1 of ($s*) and 1 of ($u*) )
            or (
                for any i in (0 .. pe.number_of_sections - 1) : ( pe.sections[i].name == ".strenc" ) and
                ( (2 of ($s*) and 1 of ($u*)) or (1 of ($s*) and 2 of ($v*)) )
            )
        )
}
