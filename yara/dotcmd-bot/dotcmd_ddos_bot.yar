/*
  botarm64, a small "dot-command" DDoS bot pushed over exposed ADB as /data/local/tmp/botarm64.
  Plain C bot: connects to a hardcoded IPv4 on tcp/5757, sends its machine type and a newline, prints "Conectado",
  then reads text lines "<.METHOD> <target> <port> <seconds> [job id]" and "STOP" / "STOP ALL" / "STOP <job id>".
  One build (static AArch64, not stripped) was examined. See note 005 at tahuyalabs.com.
*/

rule DotCmd_DDoS_Bot_Method_Table
{
    meta:
        description = "DDoS bot with dot-prefixed method names (.UDPBYPASS .OVHUDP .STDHEX .FIVEM .RAKNET ...) and STOP ALL control; written to survive stripping and other architectures, which is untested"
        date = "2026-12-06"
        reference_sha256 = "d245f5dce1d5783f6744b5f555531e7649c008f52f8713f79562162cd1934d78"
    strings:
        $m1 = ".UDPBYPASS\x00" ascii
        $m2 = ".UDPFRAG\x00" ascii
        $m3 = ".UDPGAME\x00" ascii
        $m4 = ".UDPKILL\x00" ascii
        $m5 = ".UDPQUERY\x00" ascii
        $m6 = ".OVHUDP\x00" ascii
        $m7 = ".OVHTCP\x00" ascii
        $m8 = ".OVHPPS\x00" ascii
        $m9 = ".STDHEX\x00" ascii
        $m10 = ".FIVEM\x00" ascii
        $m11 = ".RAKNET\x00" ascii
        $m12 = ".MCPE\x00" ascii
        $c1 = "STOP ALL" ascii
        $c2 = "Conectado" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 4MB and 8 of ($m*) and 1 of ($c*)
}

rule DotCmd_DDoS_Bot_Unstripped_Symbols
{
    meta:
        description = "Same bot, unstripped build: per-method source and function names kept in the symbol table"
        date = "2026-12-06"
        reference_sha256 = "d245f5dce1d5783f6744b5f555531e7649c008f52f8713f79562162cd1934d78"
    strings:
        $s1 = "method_udpbypass" ascii
        $s2 = "method_ovhpps" ascii
        $s3 = "method_stdhex" ascii
        $s4 = "method_raknet" ascii
        $s5 = "registry_dispatch" ascii
        $s6 = "udp_hex_worker" ascii
        $s7 = "connect_loop" ascii
        $s8 = "sleep_rand_ms" ascii
        $f1 = "udpbypass.c" ascii
        $f2 = "ovhpps.c" ascii
        $f3 = "stdhex.c" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 4MB and 5 of ($s*) and 2 of ($f*)
}

rule DotCmd_DDoS_Bot_C2_162_35_39_68
{
    meta:
        description = "This build's configuration: control address literal 162.35.39.68 next to the bot's control strings (port 5757 is built in code, not matched here)"
        date = "2026-12-06"
        reference_sha256 = "d245f5dce1d5783f6744b5f555531e7649c008f52f8713f79562162cd1934d78"
    strings:
        $ip = "162.35.39.68\x00" ascii
        $c1 = "STOP ALL" ascii
        $c2 = "Conectado" ascii
        $m1 = ".UDPBYPASS" ascii
        $m2 = ".OVHTCP" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 4MB and $ip and 1 of ($c*) and 1 of ($m*)
}
