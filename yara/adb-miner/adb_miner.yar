/*
  ADB.Miner kit (2018), two revisions: worm 'trinity' / 'log', container 'endat' / 'bdat'
  (127-letter header + AES-256-CBC 7z holding rtsh.sh, the Coinhive WebView APK and XMRig 'xig' / 'rig'),
  and the static 'nohup' helper. See note 002 at tahuyalabs.com.
  The worm rule keys on adb command templates, payload paths and package names; the container key is not included.
  Tested with YARA 4.5: the worm, container and nohup rules were re-tested after the key string was removed, against
  first-revision kit files; the second-revision worm was not re-tested. No hits on system binaries and libraries.
*/
rule AdbMiner_Trinity_Worm_ELF
{
    meta:
        description = "ADB.Miner 'trinity' / 'log' worm/dropper ELF (ARM, static bionic, Obfuscator-LLVM): adb client command templates, payload paths, package names"
        date = "2026-12-01"
        reference_sha256 = "71ecfb7bbc015b2b192c05f726468b6f08fcc804c093c718b950e688cc414af5"
    strings:
        $a1 = "adb -s %s:5555 shell \"%s su -c %s\"" ascii
        $a2 = "adb -s %s:5555 push %s %s" ascii
        $a3 = "adb -s %s:5555 shell \"rm -rf /data/local/tmp/*\"" ascii
        $a4 = "adb -s %s:5555 get-state" ascii
        $p1 = "/data/local/tmp/endat" ascii
        $p2 = "/data/local/tmp/trinity" ascii
        $p3 = "/data/local/tmp/lock0.txt" ascii
        $p4 = "/data/local/tmp/xig" ascii
        $p5 = "/data/local/tmp/bdat" ascii
        $p6 = "/data/local/tmp/lk.txt" ascii
        $p7 = "/data/local/tmp/rig" ascii
        $p8 = "/data/local/tmp/tv.apk" ascii
        $n1 = "com.ufo.miner/com.example.test.MainActivity" ascii
        $n5 = "com.google.home.tv/com.example.test.MainActivity" ascii
        $n2 = "com.android.good.miner" ascii
        $n3 = "com.google.time.timer" ascii
        $n4 = "droidbot" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 2MB and 2 of ($a*) and 2 of ($p*) and 1 of ($n*)
}

rule AdbMiner_Trinity_Endat_Container
{
    meta:
        description = "ADB.Miner 'endat' payload container: 127 lowercase letters (libc rand()%26 with the default seed) + NUL, then an AES-256-CBC body in 16-byte blocks"
        date = "2026-12-01"
        reference_sha256 = "a1b6223a3ecb37b9f7e4a52909a08d9fd8f8f80aee46466127ea0f078c7f5437"
    strings:
        $hdr = "nwlrbbmqbhcdarzowkkyhiddqscdxrjmowfrxsjybldbefsarcbynecdyggxxpklorellnmpapqfwkhopkmcoqhnwnkuewhsqmgbbuqcljjivswmdkqtbxixmvtrrbl" ascii
    condition:
        $hdr at 0 and uint8(127) == 0 and filesize > 4KB and filesize < 20MB and filesize % 16 == 0
}

rule AdbMiner_Nohup_Helper_ELF
{
    meta:
        description = "Static ARM/bionic 'nohup' helper pushed with ADB.Miner trinity (ignores signals, optional -n, then execvp). Dual-use tool: a hit means 'same helper build', not malice on its own"
        date = "2026-12-01"
        reference_sha256 = "d7188b8c575367e10ea8b36ec7cca067ef6ce6d26ffa8c74b3faa0b14ebb8ff0"
    strings:
        $u = "Usage: %s [-n] program args...\n" ascii
        $b = "bionic/libc/bionic/libc_logging.cpp" ascii
        $e = "execvp: " ascii
        $s = "/system/bin/sh" ascii
    condition:
        uint32(0) == 0x464c457f and uint16(18) == 40 and filesize < 400KB and all of them
}

rule AdbMiner_Xig_XMRig_Hardcoded_Config
{
    meta:
        description = "ADB.Miner 'xig' / 'rig' (same file under both names): XMRig 2.6.3 (ARM) with wallet and pool addresses compiled in. Found inside the decrypted endat/bdat archive"
        date = "2026-12-01"
        reference_sha256 = "aa85b6b8bcd3d90c2221bd6431733463d5660bf6ef3d4f0d8a9c08c07288aaed"
    strings:
        $w  = "44XT4KvmobTQfeWa6PCQF5RDosr2MLWm43AsaE3o5iNRXXTfDbYk2VPHTVedTQHZyfXNzMn8YYF2466d3FSDT7gJS8gdHAr" ascii
        $p1 = "139.99.9.133:5555" ascii
        $p2 = "78.46.89.102:7777" ascii
        $l  = "/data/local/tmp/xig.log" ascii
        $x  = "XMRig" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 5MB and $x and ( $w or ( $p1 and $p2 ) ) and ( $l or $p1 or $p2 )
}

rule AdbMiner_Rtsh_Root_Persistence_Script
{
    meta:
        description = "ADB.Miner 'rtsh.sh': replaces /system/bin/debuggerd, ddexe (and in the older script install-recovery.sh) with wrappers that start the worm from /data/local/tmp (named 'trinity' in the first kit, 'log' in the second). Also matches the wrapper scripts it writes"
        date = "2026-12-01"
        reference_sha256 = "426d8adbd84c7a12fedea5e171f6f57d6cb36ab0b5e8ee91932f148679b05bfe"
        reference_sha256_2 = "fc0981f8a2721e00f003979ef4cfe1c2fd71cb3eab7ad63eeeff4738af54f778"
    strings:
        $t  = /if \[ -f \/data\/local\/tmp\/[A-Za-z0-9._-]{1,16} \]; then \/data\/local\/tmp\/[A-Za-z0-9._-]{1,16}; fi/ ascii
        $m  = "botsuinit_1_1.txt" ascii
        $r1 = "/system/bin/debuggerd_real" ascii
        $r2 = "/system/bin/ddexe_real" ascii
        $r3 = "/system/etc/install-recovery-2.sh" ascii
    condition:
        filesize < 64KB and uint16(0) == 0x2123 and $t and ( $m or 1 of ($r*) )
}

rule AdbMiner_Coinhive_WebView_APK
{
    meta:
        description = "ADB.Miner Coinhive WebView miner APK, unextracted, any package name (seen as com.ufo.miner 'ufo.apk' and com.google.home.tv 'tv.apk'): zip central-directory entry for assets/run.html with the CRC-32 and size of the Coinhive loader page, or the deflated start of that page, plus the ADT template layout"
        date = "2026-12-01"
        reference_sha256 = "7a48c93c5cb63a09505a009260d1cca8203285e0c1c6ff5b0df9cbb470820865"
        earlier_sha256 = "0d3c687ffc30e185b836b99bd07fa2b0d460a090626f6bbbd40a95b98ea70257"
    strings:
        // central directory header: PK\x01\x02, crc32 0xcce707bd, any compressed size, uncompressed size 226, name length 15, name
        $cd   = { 50 4b 01 02 [12] bd 07 e7 cc ?? ?? 00 00 e2 00 00 00 0f 00 [16] 61 73 73 65 74 73 2f 72 75 6e 2e 68 74 6d 6c }
        // raw deflate of: <script src="https://coinhive.com/
        $defl = { b3 29 4e 2e ca 2c 28 51 28 2e 4a b6 55 ca 28 29 29 28 b6 d2 d7 4f ce cf cc cb c8 2c 4b d5 4b ce cf d5 }
        $n1   = "assets/run.html" ascii
        $n2   = "res/layout/activity_main.xml" ascii
        $n3   = "classes.dex" ascii
        $pk1  = "com.ufo.miner" wide
        $pk2  = "com.google.home.tv" wide
    condition:
        uint32(0) == 0x04034b50 and filesize < 300KB and $n1 and $n2 and $n3 and ( $cd or $defl or ( 1 of ($pk*) and #n1 >= 2 ) )
}
