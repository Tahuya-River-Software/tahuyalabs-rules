/*
  morte: a Mirai fork of the Condi branch (self-name ".morte"), a DDoS bot with rc/cron persistence, delivered over exposed ADB.
  Written from static analysis of one ARM build: the UPX-packed file as delivered and its statically unpacked form.
  Limits: the bot rules are plain-string rules and match only an unpacked copy or memory; the UPX-packed file as delivered does not match.
  No key material is used: the configuration rule matches the decoded control name under any single-byte XOR. See note 012 at tahuyalabs.com.
*/

rule Morte_Mirai_Condi_Bot_Unpacked
{
    meta:
        description = "morte Mirai/Condi fork, unpacked ELF (any architecture): persistence marker, hook-line templates, Condi kill names, flood payload literals"
        date = "2026-12-11"
        scope = "unpacked form or memory image; plain strings, so a packed file does not match"
    strings:
        $m1 = ".morte" fullword ascii
        $m2 = "%s.rm" fullword ascii
        $h1 = "[ -x %s ] && (%s >/dev/null 2>&1 &) || true" ascii
        $h2 = "@reboot root %s >/dev/null 2>&1" ascii
        $k1 = "/tmp/condinetwork" ascii
        $k2 = "/var/CondiBot" ascii
        $k3 = "/tmp/zxcr9999" ascii
        $a1 = "FXServer/7290 gta5" ascii
        $a2 = "MC|BOpen" ascii
        $u1 = "ftpget -v -u anonymous -p anonymous -P 21 %s %s %s" ascii
        $u2 = "cd %s && tftp -g -r %s %s" ascii
        $n1 = "mckill" fullword ascii
        $n2 = "handshake" fullword ascii
        $n3 = "ovpn" fullword ascii
        $n4 = "wgl" fullword ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 2MB and
        $m1 and ($m2 or 1 of ($h*)) and 1 of ($k*) and 2 of ($a*, $u*) and 2 of ($n*)
}

rule Morte_Mirai_Condi_Symbols
{
    meta:
        description = "morte fork, unstripped build: function and object names kept in .symtab"
        date = "2026-12-11"
        scope = "unpacked, unstripped builds only"
    strings:
        $s1 = "killer_condi" fullword ascii
        $s3 = "attack_mckill" fullword ascii
        $s4 = "atk_register" fullword ascii
        $s5 = "bot_standdown" fullword ascii
        $s6 = "disable_commands" fullword ascii
        $s7 = "attack_mixamp" fullword ascii
        $s8 = "handle_update" fullword ascii
    condition:
        uint32(0) == 0x464c457f and 5 of them
}

rule Morte_Mirai_Condi_Config_An7dar
{
    meta:
        description = "morte fork, this build's configuration: control-server name hck.an7dar.online, stored single-byte-XORed in the Mirai string table (any key) or in clear (memory, logs, notes)"
        date = "2026-12-11"
        c2 = "hck[.]an7dar[.]online tcp/12121, fallback 38[.]87[.]116[.]168"
    strings:
        $c1x = "hck.an7dar.online" xor(0x01-0xff)
        $c1p = "hck.an7dar.online" ascii wide nocase
    condition:
        any of them
}

rule Morte_Adb_Delivery_Text
{
    meta:
        description = "morte delivery over ADB as logged by the honeypot (typed shell lines, no loader script exists): download path /00101010101001/ and the wget/curl one-liners that end in chmod 777 and ./morte.<arch>"
        date = "2026-12-11"
        scope = "log text, pcap payload, shell history"
    strings:
        $dir = "/00101010101001/" ascii
        $n1 = "/00101010101001/morte." ascii
        $l1 = /cd \/data\/local\/tmp && (busybox )?(wget|curl) http:\/\/[0-9.]{7,15}(:[0-9]{1,5})?\/[0-9A-Za-z_\/]{1,40}\/morte\.[a-z0-9_]{2,8} -[Oo] morte\.[a-z0-9_]{2,8} && chmod 777 morte\.[a-z0-9_]{2,8} && \.\/morte\.[a-z0-9_]{2,8}/ ascii
        $p1 = "/data/local/tmp/morte." ascii
        $w1 = "touch /data/local/tmp/.tw" ascii
    condition:
        $n1 or $l1 or ($dir and ($p1 or $w1)) or ($p1 and $w1)
}
