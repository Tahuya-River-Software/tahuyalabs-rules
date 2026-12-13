/*
  Rules for a Rust DDoS bot delivered as bot.<arch> inside a Rust unpacking stub (labels pack-v3-magic / pack-v3-encrypt), and its loader script.
  Written from static analysis of one big-endian MIPS build: the file as delivered, the packed middle layer and the statically unpacked program.
  Limits: the three program rules match only the unpacked program or a memory image; the middle layer (plain UPX) has no rule; other architectures were not available.
  No key material and no control address is used: the settings rule holds slot tags only, the text rules hold the program's own diagnostic texts.
  Rule names and status are kept from the working drafts.
*/

rule packv3_rust_stub_elf_draft
{
    meta:
        description = "ELF with a Rust unpacking stub that carries a compressed, enciphered payload after the program segments (labels pack-v3-magic / pack-v3-encrypt)"
        status = "draft"
        date = "2026-12-12"
    strings:
        $l1 = "pack-v3-magic" ascii
        $l2 = "pack-v3-encrypt" ascii
        $s1 = "src/bin/stub.rs" ascii
        $c1 = "lz4_flex-" ascii
        $c2 = "chacha20-" ascii
        $p1 = "/proc/self/exe" ascii
        $p2 = "/proc/self/fd/" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 4MB and $l1 and $l2 and 2 of ($s1, $c1, $c2) and all of ($p*)
}

rule packv3_rust_stub_labels_only_draft
{
    meta:
        description = "Looser form of the rule above for builds without cargo path strings"
        status = "draft"
        date = "2026-12-12"
    strings:
        $l1 = "pack-v3-magic" ascii
        $l2 = "pack-v3-encrypt" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 4MB and all of them
}

rule bot_dot_arch_loader_sh_draft
{
    meta:
        description = "loader.sh that maps uname -m to bot.<arch>, fetches it with a wget/curl/tftp/ftpget chain, runs it with the script's arguments and removes itself"
        reference_sha256 = "6d6d0ae6eebc42e157f5f3442804e60012a9ebeabb1219abb4da8c7c0d1dc023"
        status = "draft"
        date = "2026-12-12"
    strings:
        $a1 = "ARCH=$(uname -m)" ascii
        $a2 = "BIN=\"bot.mipsel\"" ascii
        $a3 = "BIN=\"bot.armv7-a\"" ascii
        $a4 = "BIN=\"bot.powerpc\"" ascii
        $s1 = "_SELF=\"$(cd \"$(dirname \"$0\")\" && pwd)/$(basename \"$0\")\"" ascii
        $f1 = "ftpget -v -u anonymous -p anonymous -P 21" ascii
        $f2 = "-c get $BIN" ascii
        $r1 = "./$BIN \"$@\" &" ascii
        $r2 = "rm -rf \"$_SELF\"" ascii
    condition:
        filesize < 8KB and $a1 and 2 of ($a2, $a3, $a4) and $s1 and 1 of ($f*) and all of ($r*)
}

rule botmips_program_text_draft
{
    meta:
        description = "Rust bot inside the pack-v3 stub: its own diagnostic, state and marker texts"
        status = "draft"
        date = "2026-12-12"
    strings:
        $a1 = "persist-device-key-v1" ascii
        $a2 = "sabotaged_and_removed size=" ascii
        $a3 = "FINAL SCORE: " ascii
        $a4 = "THRESHOLD HIT" ascii
        $a5 = "network_blackhole: +" ascii
        $a6 = "honeypot_paths: +" ascii
        $a7 = "pid_density: +" ascii
        $a8 = "[antire] " ascii
        $a9 = "/tmp/.bot_debug.log" ascii
        $a10 = "use connect_h3() for HTTP/3" ascii
        $a11 = "_SD_BG" ascii
        $a12 = ".kworker_cache" ascii
        $a13 = ".udevd_cache" ascii
        $a14 = "fastly-no-shield: 1" ascii
        $a15 = "x-ngenix-cache: " ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 8MB and 7 of them
}

rule botmips_program_russian_diagnostics_draft
{
    meta:
        description = "Same bot, by the Russian-language trace texts of its TLS / QUIC / HTTP3 client (UTF-8)"
        status = "draft"
        date = "2026-12-12"
    strings:
        $q = "QUIC: " ascii
        $t = "TLS1.3: " ascii
        $r1 = { d0 bf d0 b0 d0 ba d0 b5 d1 82 20 d1 80 d0 b0 d1 81 d1 88 d0 b8 d1 84 d1 80 d0 be d0 b2 d0 b0 d0 bd }
        $r2 = { d0 bf d0 be d0 b4 d0 ba d0 bb d1 8e d1 87 d0 b0 d1 8e d1 81 d1 8c 20 d0 ba }
        $r3 = { d0 bf d0 b0 d0 b4 d0 b4 d0 b8 d0 bd d0 b3 20 d0 b4 d0 be 20 31 32 30 30 }
        $r4 = { d0 bf d1 80 d0 be d0 b1 d1 83 d1 8e 20 54 4c 53 20 31 2e 32 }
        $r5 = { d1 80 d0 b5 d1 82 d1 80 d0 b0 d0 bd d1 81 d0 bc d0 b8 d1 82 20 49 6e 69 74 69 61 6c }
    condition:
        uint32(0) == 0x464c457f and filesize < 8MB and $q and $t and 3 of ($r*)
}

rule botmips_program_settings_slots_draft
{
    meta:
        description = "Same bot, by the tag bytes of its settings block (tags only, no setting values)"
        status = "draft"
        date = "2026-12-12"
    strings:
        $s1 = { DE C2 01 5A 7F 33 90 }
        $s2 = { DE C2 02 5A 7F 33 90 }
        $s3 = { DE C2 03 5A 7F 33 90 }
        $s4 = { DE C2 04 5A 7F 33 90 }
        $s5 = { DE C2 05 5A 7F 33 90 }
        $s6 = { DE C2 06 5A 7F 33 90 }
    condition:
        uint32(0) == 0x464c457f and filesize < 8MB and 5 of them
}
