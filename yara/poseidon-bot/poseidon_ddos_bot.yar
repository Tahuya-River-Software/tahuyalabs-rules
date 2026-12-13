/*
  "Poseidon" DDoS bot, delivered over exposed ADB as poseidon_universal.apk (package com.poseidon.network).
  The APK has no classes.dex; it carries four unstripped Android NDK libraries at <abi>/libposeidon.so.
  The rules do not contain the cipher key or nonce strings.
  One package was examined. See note 006 at tahuyalabs.com.
*/

rule Poseidon_DDoS_Bot_Native
{
    meta:
        description = "Poseidon DDoS bot native code (libposeidon.so, any ABI, stripped or not): method table, UPDATE/attack line formats, .sys-cache/net-helper persistence"
        date = "2026-12-06"
        reference_sha256 = "1620a9ce84313f20cc05b58e6396d0d4304778dc9fdd356cfe3ae392d9766044"
    strings:
        $m1 = "udpbypass\x00" ascii
        $m2 = "tcpbypass\x00" ascii
        $m3 = "priv-flood\x00" ascii
        $m4 = "pps-flood\x00" ascii
        $m5 = "mix-flood\x00" ascii
        $m6 = "fortnite\x00" ascii
        $m7 = "roblox\x00" ascii
        $m8 = "discord\x00" ascii
        $m9 = "raknet\x00" ascii
        $m10 = "fivem\x00" ascii
        $f1 = "%d %s %s %s %d" ascii
        $f2 = "UPDATE %s" ascii
        $f3 = "curl -s -o %s %s || wget -q -O %s %s" ascii
        $p1 = "/data/local/tmp/.sys-cache" ascii
        $p2 = "%s/net-helper" ascii
        $p3 = "/system/etc/install-recovery.sh" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 2MB and
        7 of ($m*) and 2 of ($f*) and 1 of ($p*)
}

rule Poseidon_DDoS_Bot_Unstripped_Symbols
{
    meta:
        description = "Poseidon DDoS bot, unstripped build: function and global names kept in the symbol tables"
        date = "2026-12-06"
        reference_sha256 = "1620a9ce84313f20cc05b58e6396d0d4304778dc9fdd356cfe3ae392d9766044"
    strings:
        $s1 = "custom_secure_decrypt" ascii
        $s2 = "custom_secure_encrypt" ascii
        $s3 = "chacha20_encrypt_stream" ascii
        $s4 = "install_persistence" ascii
        $s5 = "handle_update" ascii
        $s6 = "global_c2_sock" ascii
        $s7 = "current_attack_id" ascii
        $t1 = "priv_flood_thread" ascii
        $t2 = "udpbypass_thread" ascii
        $t3 = "fortnite_flood_thread" ascii
        $t4 = "ts3_flood_thread" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 2MB and 5 of ($s*) and ( 1 of ($t*) or 7 of ($s*) )
}

rule Poseidon_DDoS_Bot_APK_Container
{
    meta:
        description = "APK/ZIP that carries libposeidon.so members (stored at <abi>/libposeidon.so, not under lib/); member names are visible in the ZIP headers even though the data is deflated"
        date = "2026-12-06"
        reference_sha256 = "1620a9ce84313f20cc05b58e6396d0d4304778dc9fdd356cfe3ae392d9766044"
    strings:
        $l1 = "arm64-v8a/libposeidon.so" ascii
        $l2 = "armeabi-v7a/libposeidon.so" ascii
        $l3 = "x86_64/libposeidon.so" ascii
        $l4 = "x86/libposeidon.so" ascii
        $mf = "AndroidManifest.xml" ascii
    condition:
        uint32(0) == 0x04034b50 and filesize < 20MB and $mf and 2 of ($l*)
}

rule Poseidon_DDoS_Bot_Config_160_202_65_102
{
    meta:
        description = "This build's configuration: control address literal 160.202.65.102 next to the Poseidon control strings (ports 5558/6969/7898 are a little-endian int table, matched as bytes)"
        date = "2026-12-06"
        reference_sha256 = "1620a9ce84313f20cc05b58e6396d0d4304778dc9fdd356cfe3ae392d9766044"
    strings:
        $ip = "160.202.65.102\x00" ascii
        $ports = { B6 15 00 00 39 1B 00 00 DA 1E 00 00 }
        $f1 = "%d %s %s %s %d" ascii
        $p2 = "%s/net-helper" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 2MB and $ip and $ports and $f1 and $p2
}

rule Poseidon_ADB_Delivery_Command_Text
{
    meta:
        description = "Log or script text of the ADB delivery one-liner: fetch poseidon_universal.apk into /data/local/tmp, chmod 755 and run the file directly"
        date = "2026-12-06"
    strings:
        $a = "poseidon_universal.apk && chmod 755 poseidon_universal.apk && ./poseidon_universal.apk" ascii
        $b = "/data/local/tmp/.test_write" ascii
    condition:
        filesize < 50MB and $a and ( $b or #a >= 2 )
}
