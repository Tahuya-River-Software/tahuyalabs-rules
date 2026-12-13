/*
  std000: a custom (non-Mirai) IoT bot for MIPS Linux devices with an encrypted control channel, floods, a scanner and heavy persistence.
  Written from static analysis of unpacked MIPS builds, big- and little-endian, and of the typed Telnet loader text.
  Reference builds (sha256): c4f94d211037b587d886ba496229bc06e9192e0ab37f8c66e18b28ce6934fd92 (little-endian) b5e7ccf1ace2bd0eb47584882256eb5917b9cfd7eb3c86f3968738ed676432e7 (big-endian)
  Limits: string based, so a packed or compressed copy matches only in memory or after unpacking; no build for another architecture was available.
  No key material is used (no key tables, cipher constants or decoder seeds). See note 011 at tahuyalabs.com.
*/

rule Std000_Bot_ELF
{
    meta:
        description = "std000 bot, unpacked ELF (any byte order): registration format, disguise name, watchdog marker paths, DVR persistence, scanner device-check texts"
        date = "2026-12-11"
        scope = "unpacked file or memory image"
    strings:
        $reg  = "%s %s %d %ld %ld %d" fullword ascii
        $nm   = "[net-worker]" fullword ascii
        $w1   = "/dev/.wdt" fullword ascii
        $w2   = "/data/local/tmp/.wdt" fullword ascii
        $w3   = "/mnt/mtd/.wdt" fullword ascii
        $lua1 = "/mnt/mtd/Config/user.lua" ascii
        $lua2 = "os.execute(\"%s %s >/dev/null 2>&1 &\")" ascii
        $udev = "%s/99-%s.rules" ascii
        $mnt  = "%95s %95s %31s %95s" ascii
        $sc1  = { 74 65 6a 6c 00 00 00 00 63 61 74 20 2f 70 72 6f 63 00 00 00 63 61 74 3a }   // "tejl" "cat /proc" "cat:" as laid out
        $sc2  = "programs included with the debian" ascii
        $sc3  = "ubuntu comes with absolutely no warranty" ascii
        $fl1  = "data=payload" fullword ascii
        $fl2  = "sec-ch-ua-platform: %s" ascii
        $wd1  = "wdtctl" fullword ascii
        $rb1  = "rebootd" fullword ascii
        $rb2  = "resetd" fullword ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 3MB and
        $reg and 2 of ($nm, $w1, $w2, $w3) and 1 of ($lua1, $lua2, $udev, $mnt) and
        2 of ($sc1, $sc2, $sc3, $fl1, $fl2, $wd1, $rb1, $rb2)
}

rule Std000_Bot_Encoded_Strings
{
    meta:
        description = "std000 bot: encoded string blobs as stored in .rodata (disguise name, rc.local path, persistence path list, hook templates, reboot-binary list, filesystem list). Same bytes in the little- and big-endian builds; the decoder seeds are not in the rule"
        date = "2026-12-11"
        scope = "unpacked file; survives stripping of every plain string"
    strings:
        $e_kworker = { 6e 7e 77 e6 ec 95 7c 44 17 3c 31 a1 a2 bb }
        $e_rclocal = { f0 cb f7 a7 9e 0f fb 89 79 6b b6 e9 0a }
        $e_paths   = { 15 8b b5 ab 41 34 63 4e 2f 45 d9 23 80 0c 9a 85 1f 42 9b e6 6d 59 49 05 70 4f 16 90 40 04 2e 80 }
        $e_tmpl    = { 7e 9f 3a b7 59 e2 13 d9 c3 75 0b 9b 39 ed 61 7d 07 d9 a4 2f 56 a9 63 d7 8e fc ee d8 78 81 98 35 }
        $e_reboot  = { d2 21 1f 42 14 d6 c8 b9 34 96 69 ea 55 41 21 21 8a cb 77 80 28 83 e4 50 80 05 49 76 ef 67 e2 3a }
        $e_fs      = { 87 fa 42 24 18 59 04 70 24 81 28 0f 43 02 41 19 22 21 8e 23 04 b8 e0 84 8a 92 a7 91 4b 6c 88 d8 }
    condition:
        uint32(0) == 0x464c457f and 3 of them
}

rule Std000_Bot_DoT_Resolver_Table
{
    meta:
        description = "std000 bot: built-in DNS-over-TLS resolver table (address, zero word) x4 followed by the 3 s timeout. The little-endian builds store the fourth address byte-swapped (4.4.8.8), an author error that is itself a marker"
        date = "2026-12-11"
    strings:
        $le = { 09 09 09 09 00 00 00 00 01 01 01 01 00 00 00 00 08 08 08 08 00 00 00 00 04 04 08 08 00 00 00 00 03 00 00 00 }
        $be = { 09 09 09 09 00 00 00 00 01 01 01 01 00 00 00 00 08 08 08 08 00 00 00 00 08 08 04 04 00 00 00 00 00 00 00 03 }
        $reg = "%s %s %d %ld %ld %d" ascii
    condition:
        uint32(0) == 0x464c457f and ($le or $be) and $reg
}

rule Std000_Telnet_Loader_Text
{
    meta:
        description = "std000 Telnet loader fetching from 77.239.124[.]124 (log text, tty log or pcap payload): .olprobe write probes, .ol.log run log, the wget/curl/tftp ladder for std000.<arch>, start argument TelnetV2, optional duplicate-daemon kill pass naming mirai and Mozi"
        date = "2026-12-11"
        scope = "text; not a file on the victim (the loader is typed, no script is dropped)"
    strings:
        $p1 = ".olprobe && echo W\"\"R" ascii
        $p2 = "/.ol.log" ascii
        $p3 = "echo A\"\"A" ascii
        $r1 = /\(\.\/std000\.[a-z0-9_]{2,10} TelnetV2 >/ ascii
        $r2 = "echo RC:$? >>" ascii
        $d1 = /(wget -O|curl -o) \/[a-z\/]{1,24}\/std000\.[a-z0-9_]{2,10} http:\/\// ascii
        $d2 = /tftp [0-9.]{7,15} -g -r std000\.[a-z0-9_]{2,10} -l / ascii
        $k1 = " klogd syslogd httpd telnetd crond sshd dropbear mirai Mozi dw wd upnp snmpd " ascii
        $k2 = "echo \"CANDS$L\"" ascii
        $c1 = "printf '%b' 'A\\0101'; echo W\"\"R" ascii
    condition:
        ($p1 and ($p2 or $p3)) or $r1 or ($r2 and $p2) or ($d1 and $d2) or ($k1 and $k2) or ($c1 and 1 of ($p*))
}
