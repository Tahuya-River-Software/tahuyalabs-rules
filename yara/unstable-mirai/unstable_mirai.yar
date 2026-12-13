/*
  "unstable": a Mirai-source DDoS bot with three added exploit scanners (JAWS web server, Huawei home gateway tcp/37215, GPON form on tcp/443)
  and four added attack methods. Written from static analysis of one ARM build, unpacked statically from its UPX form.
  Limits: one build of one architecture was available. The string rules match the unpacked file or a memory image, not the UPX-packed file.
  No rule holds a control address, a download host, a login entry or key material; table texts are matched with the xor modifier.
*/

rule Mirai_Unstable_Table_Texts
{
    meta:
        description = "unstable Mirai fork: start-up banner and Telnet probe token as stored in the single-byte-encoded string table (any byte value, any architecture)"
        date = "2026-12-12"
        scope = "unpacked file or memory image"
    strings:
        $banner = "unstable_is_the_history_of_universe" xor(0x01-0xff)
        $probe  = "/bin/busybox UNSTABLE" xor(0x01-0xff)
        $reply  = "UNSTABLE: applet not found" xor(0x01-0xff)
    condition:
        $banner or ($probe and $reply)
}

rule Mirai_Unstable_Exploit_Texts
{
    meta:
        description = "unstable Mirai fork: plain texts of the three added exploit requests (drop names, start argument, request lines, User-Agent pair)"
        date = "2026-12-12"
        scope = "unpacked file or memory image"
    strings:
        $h1 = " -l /tmp/.hiroshima -r /" ascii
        $h2 = "/tmp/.hiroshima huawei.selfrep" ascii
        $h3 = "<NewDownloadURL>$(echo HUAWEIUPNP)</NewDownloadURL>" ascii
        $g1 = "POST /GponForm/diag_Form?style/ HTTP/1.1" ascii
        $g2 = "+-O+/tmp/gaf;sh+/tmp/gaf`&ipv=0" ascii
        $j1 = "GET /shell?cd+/tmp;rm+-rf+*;wget+" ascii
        $j2 = "/jaws;sh+/tmp/jaws HTTP/1.1" ascii
        $u1 = "User-Agent: Hello, World\r\n" ascii
        $u2 = "User-Agent: Hello, world\r\n" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 2MB and
        ( ($h1 and $h2) or ($g1 and $g2) or 4 of them )
}

rule Mirai_Unstable_Gpon_First_Octet_Table
{
    meta:
        description = "unstable Mirai fork: the 15-entry table of first address octets used by the GPON tcp/443 scanner, as 32-bit words (little- or big-endian)"
        date = "2026-12-12"
        scope = "unpacked file or memory image; survives stripping"
    strings:
        $le = { 2a 00 00 00 d4 00 00 00 6d 00 00 00 05 00 00 00 76 00 00 00 d2 00 00 00 b2 00 00 00 5e 00 00 00
                02 00 00 00 25 00 00 00 4f 00 00 00 ca 00 00 00 94 00 00 00 75 00 00 00 7b 00 00 00 }
        $be = { 00 00 00 2a 00 00 00 d4 00 00 00 6d 00 00 00 05 00 00 00 76 00 00 00 d2 00 00 00 b2 00 00 00 5e
                00 00 00 02 00 00 00 25 00 00 00 4f 00 00 00 ca 00 00 00 94 00 00 00 75 00 00 00 7b }
    condition:
        uint32(0) == 0x464c457f and ($le or $be)
}

rule Mirai_Unstable_Symbols
{
    meta:
        description = "unstable Mirai fork, not stripped: function and object names of the added scanners and attack methods beside the Mirai source names"
        date = "2026-12-12"
        scope = "unpacked file with its symbol table"
    strings:
        $s1 = "gpon443_scanner" fullword ascii
        $s2 = "gpon443_ranges" fullword ascii
        $s3 = "huaweiscanner_scanner_init" fullword ascii
        $s4 = "jaws_scanner" fullword ascii
        $s5 = "attack_udp_stdhex" fullword ascii
        $s6 = "attack_method_raw" fullword ascii
        $s7 = "attack_tcp_bypass" fullword ascii
        $s8 = "attack_udp_custom" fullword ascii
        $m1 = "table_unlock_val" fullword ascii
        $m2 = "ensure_single_instance" fullword ascii
    condition:
        uint32(0) == 0x464c457f and 1 of ($m*) and 5 of ($s*)
}

rule Mirai_Unstable_Packed_UPX_Build
{
    meta:
        description = "unstable Mirai fork, UPX-packed ARM build: stock UPX 3.95 header and trailer whose recorded unpacked size and checksums are those of the one build analysed. Nothing of the bot itself is visible in the packed form, so this rule finds this build only and a repack breaks it"
        date = "2026-12-12"
        scope = "packed file, exact build"
    strings:
        $trailer = { 55 50 58 21 0d 17 0e 0a c1 70 05 e9 52 f6 25 eb 08 d2 00 00 4e 3d 00 00 00 6e 02 00 }
    condition:
        uint32(0) == 0x464c457f and uint16(0x12) == 0x28 and filesize < 100KB and
        uint32(0x98) == 0x21585055 and uint32(0xa4) == 0x00026e00 and
        $trailer in (filesize - 64 .. filesize)
}
