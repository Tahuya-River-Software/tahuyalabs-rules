/*
  "deathstar" Mirai fork (loader smhfatty.sh, bot id argument NubilaTelnetArmy), delivered over Telnet.
  Written from static analysis of six unpacked builds (i386, mips, mipsel, powerpc, armv4l, armv6l).
  No key material is used: the configuration rule relies on YARA's xor modifier over the decoded names.
  Every string below sits in the bot's data sections, so a packed copy will not match on disk; scan an
  unpacked copy or process memory in that case. See note 009 at tahuyalabs.com.
*/

rule Deathstar_Mirai_Bot_Unpacked
{
    meta:
        description = "deathstar Mirai fork, unpacked ELF: honeypot ipset name, start marker, RAM probe format, extended watchdog list, fixed UDP payload"
        date = "2026-12-07"
        reference_sha256 = "f93ccf6dda64d7e25a07fcdbb62e524099fdcc8125ea8a24f1a3105d7ad6db7e"
    strings:
        $ipset   = "bot_honeypot" fullword ascii
        $marker  = "zenci" fullword ascii
        $mem     = "MemTotal: %ld kB" ascii
        $match   = "--match-set" fullword ascii
        $wd1     = "/dev/FTWDT101/watchdog" ascii
        $wd2     = "/dev/earlywatchdog" ascii
        $wd3     = "/dev/hdwatchdog9" ascii
        $fd      = "/proc/%s/fd" ascii
        $ppid    = "PPid:" ascii
        $udp16   = { 04 00 00 00 63 6F 6E 6E 65 63 74 00 00 00 00 00 FF FF FF FF 69 70 00 00 }
    condition:
        uint32(0) == 0x464C457F and filesize < 2MB and
        $ipset and 5 of ($marker, $mem, $match, $wd1, $wd2, $wd3, $fd, $ppid, $udp16)
}

rule Deathstar_Mirai_Bot_VectorTable
{
    meta:
        description = "deathstar Mirai fork: the 15-entry attack vector id table (ids 0,1,9,11,3,4,5,10,13,14,6,7,12,15,16 as 32-bit words, either byte order) next to the fixed 24-byte UDP payload. Survives a changed configuration and changed strings, not packing"
        date = "2026-12-07"
        reference_sha256 = "f93ccf6dda64d7e25a07fcdbb62e524099fdcc8125ea8a24f1a3105d7ad6db7e"
    strings:
        $ids_le = { 00 00 00 00 01 00 00 00 09 00 00 00 0B 00 00 00 03 00 00 00 04 00 00 00 05 00 00 00 0A 00 00 00
                    0D 00 00 00 0E 00 00 00 06 00 00 00 07 00 00 00 0C 00 00 00 0F 00 00 00 10 00 00 00 }
        $ids_be = { 00 00 00 00 00 00 00 01 00 00 00 09 00 00 00 0B 00 00 00 03 00 00 00 04 00 00 00 05 00 00 00 0A
                    00 00 00 0D 00 00 00 0E 00 00 00 06 00 00 00 07 00 00 00 0C 00 00 00 0F 00 00 00 10 }
        $udp16  = { 04 00 00 00 63 6F 6E 6E 65 63 74 00 00 00 00 00 FF FF FF FF 69 70 00 00 }
    condition:
        uint32(0) == 0x464C457F and filesize < 2MB and ($ids_le or $ids_be) and $udp16
}

rule Deathstar_Mirai_Config_Homelabnode
{
    meta:
        description = "deathstar build configuration: control-server names under homelabnode.qzz.io, stored single-byte-XORed in the Mirai string table (any key) or in clear (memory, logs)"
        date = "2026-12-07"
    strings:
        $c1x = "boobies.homelabnode.qzz.io" xor(0x01-0xff)
        $c2x = "wut1.homelabnode.qzz.io" xor(0x01-0xff)
        $c1p = "boobies.homelabnode.qzz.io" ascii wide nocase
        $c2p = "wut1.homelabnode.qzz.io" ascii wide nocase
    condition:
        any of them
}

rule Deathstar_Loader_Smhfatty_Sh
{
    meta:
        description = "smhfatty.sh loader of the deathstar bot: one wget/curl/busybox line per architecture, payloads named deathstar<arch>, bot id passed as the only argument"
        date = "2026-12-07"
        reference_sha256 = "cc7c94765271c3243104cdf0531dab6e51ebbd28ad0e8f3be306caa563353a68"
    strings:
        $path  = "/wajio291/deathstar" ascii
        $id    = "\"NubilaTelnetArmy\"" ascii
        $get   = /wget http:\/\/[0-9a-zA-Z.\-]{4,64}(:[0-9]{2,5})?\/[0-9A-Za-z_\-\/]{0,40}deathstar[a-z0-9_]{2,10} -O deathstar[a-z0-9_]{2,10} \|\| curl /
        $run   = /chmod 777 deathstar[a-z0-9_]{2,10}; \.\/deathstar[a-z0-9_]{2,10} "/
    condition:
        filesize < 64KB and ( ($path and $id) or (#get >= 3 and #run >= 3) )
}

rule Deathstar_Telnet_Dropper_Command
{
    meta:
        description = "Text of the Telnet session that delivers smhfatty.sh (shell history, logs, capture text): write probe, kill of every process without a shared library mapping, fetch and run of the loader"
        date = "2026-12-07"
    strings:
        $kill1 = "suspicious=true; while IFS= read -r line" ascii
        $kill2 = "*\\\"/lib/\\\"*|*\\\"/lib64/\\\"*|*\\\".so\\\"*) suspicious=false" ascii
        $kill3 = "*\"/lib/\"*|*\"/lib64/\"*|*\".so\"*) suspicious=false" ascii
        $fetch = "/smhfatty.sh || curl " ascii
        $run   = "sh smhfatty.sh || ./smhfatty.sh" ascii
        $probe = "echo WRITABLE >/tmp/.testfile" ascii
        $fail  = "echo DOWNLOAD_FAILED" ascii
    condition:
        $run or ($fetch and 1 of ($kill*, $probe, $fail)) or (1 of ($kill*) and $probe)
}
