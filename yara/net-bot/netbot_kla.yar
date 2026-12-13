/*
  net_bot (kla.sh loader), Mirai-derived DDoS and reverse-proxy bot; payload host and C2 160.119.66[.]206.
  kla.sh fetches net.<arch> for 14 CPU architectures (x86_64, x86, i486, i686, mips, mpsl, arm, arm5, arm6, arm7, ppc,
  m68k, sh4, arc). An earlier and a later build were examined; the later one adds a lock-file / abstract-socket
  single-instance scheme and drops the "[proxy]" debug strings and /tmp/proxy_err.log.
  The ChaCha20 key is not included. Compiles with YARA 4.5. The rules matched every build examined and the kla.sh
  loader before one string and the key rule were removed; they were not re-tested after that edit. No hits on system
  binaries and libraries.
  See note 003 at tahuyalabs.com.
*/
rule NetBot_Kla_Mirai_Proxy_Bot
{
    meta:
        description = "net_bot (kla.sh campaign) Mirai-derived DDoS/proxy bot, any architecture: persistence + proxy + updater strings and XOR-0x09 table"
        date = "2026-12-01"
        reference_sha256 = "3674a103804cac96027fe1cf62aaab4948c1d547d1c885542177a263103b4260"
    strings:
        // plaintext, arch independent
        $p1 = "/var/tmp/.sys_recovery.sh" ascii
        $p2 = "/etc/systemd/system/netd.service" ascii
        $p3 = "/etc/cron.d/.sys_update" ascii
        $p4 = "/etc/init.d/.sys_daemon" ascii
        $p5 = "Description=Network Daemon" ascii
        $x1 = "[proxy] proxy_handle_connect called" ascii
        $x2 = "[proxy] resolve_domain_ip failed" ascii
        $x3 = "/tmp/proxy_err.log" ascii
        $u1 = "NET_POST_UPDATE" ascii
        $u2 = "/bins/net." ascii
        $g2 = "sourcelitev2" ascii
        // Mirai table entries, XOR 0x09 including the encoded NUL terminator
        $t1 = { 45 46 45 29 40 47 4f 4c 4a 5d 4c 4d 29 48 4e 48 40 47 09 }                      // "LOL INFECTED AGAIN\0"
        $t2 = { 42 3d 7a 3c 63 78 3f 58 45 44 58 58 4b 5f 3d 30 59 3c 4a 45 42 43 53 73 }        // "K4s5jq6QLMQQBV49P5CLKJZz..."
        $t3 = { 6d 6b 71 4e 4a 7a 42 47 6d 3c 58 3a 63 78 45 3f 7a 7b 7b 70 70 50 6a 3d }        // "dbxGCsKNd5Q3jqL6srryyYc4..."
        $t4 = { 26 6d 6c 7f 26 4f 5d 5e 4d 5d 38 39 38 55 29 7e 68 7d 6a 61 6d 66 6e 09 }        // "/dev/FTWDT101\ watchdog\0"
        // later build: lock-file names XOR 0x09 (stored outside the table), and the lock hand-over variable
        $l1 = { 26 7f 68 7b 26 7d 64 79 26 27 67 6a 7d 65 27 65 66 6a 62 }                       // "/var/tmp/.nctl.lock"
        $l2 = { 26 6d 6c 7f 26 7a 61 64 26 27 67 6a 7d 65 27 65 66 6a 62 }                       // "/dev/shm/.nctl.lock"
        $l3 = "NET_LOCK_FD" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 2MB and
        (
            ( 2 of ($p*) and 1 of ($x*) and 1 of ($u*) ) or
            ( 2 of ($p*) and 2 of ($l*) and 1 of ($u*) ) or
            ( 2 of ($t*) and ( 1 of ($p*) or 1 of ($x*) or 1 of ($g*) ) ) or
            ( $t2 and $t3 )
        )
}


rule NetBot_Kla_C2_Checkin_Strings
{
    meta:
        description = "net_bot C2/updater check-in material: plaintext updater probe 'XOR\\0' and '/bins/net.', the HTTP/1.0 update request pieces and the NET_POST_UPDATE hand-over variable, plus at least one XOR-0x09 table entry"
        date = "2026-12-01"
    strings:
        $probe = { 00 58 4f 52 00 }                                                   // updater probe "XOR" + NUL as its own string
        $bins  = { 2f 62 69 6e 73 2f 6e 65 74 2e 00 }                                 // "/bins/net." + NUL (arch tag appended at run time)
        $http  = " HTTP/1.0\r\nHost: " ascii
        $env   = "NET_POST_UPDATE" ascii
        $t1 = { 45 46 45 29 40 47 4f 4c 4a 5d 4c 4d 29 48 4e 48 40 47 09 }            // "LOL INFECTED AGAIN\0" ^ 0x09
        $t2 = { 42 40 45 45 48 5d 5d 42 09 }                                          // "KILLATTK\0" ^ 0x09
        $t3 = { 26 6d 6c 7f 26 7e 68 7d 6a 61 6d 66 6e 09 }                           // "/dev/watchdog\0" ^ 0x09
    condition:
        uint32(0) == 0x464c457f and filesize < 2MB and $probe and $bins and $http and $env and 1 of ($t*)
}

rule NetBot_Kla_Loader_Script
{
    meta:
        description = "kla.sh style shell loader: fetches /bins/net.<arch> as net_bot and runs it with the arch tag"
        date = "2026-12-01"
    strings:
        $a = "/bins/net." ascii
        $b = /-[Oo] net_bot && chmod 777 net_bot && \.\/net_bot net\.[a-z0-9_]{2,8}/ ascii
        $c = "rm -rf net_bot" ascii
    condition:
        filesize < 64KB and uint16(0) == 0x2123 and #a >= 4 and $b and $c
}

rule NetBot_Kla_Rebuild_InstanceLock
{
    meta:
        description = "net_bot later build: same C2/key/table as the earlier build plus XOR-0x09 lock-file paths (.nctl.lock in /var/tmp, /dev/shm, /tmp), the NET_LOCK_FD hand-over variable and the pkill clean-up of old watchdog scripts. Written not to match the earlier build"
        date = "2026-12-01"
    strings:
        $l1 = { 26 7f 68 7b 26 7d 64 79 26 27 67 6a 7d 65 27 65 66 6a 62 }      // "/var/tmp/.nctl.lock" ^ 0x09
        $l2 = { 26 6d 6c 7f 26 7a 61 64 26 27 67 6a 7d 65 27 65 66 6a 62 }      // "/dev/shm/.nctl.lock" ^ 0x09
        $l3 = { 26 7d 64 79 26 27 67 6a 7d 65 27 65 66 6a 62 }                  // "/tmp/.nctl.lock" ^ 0x09
        $e1 = "NET_LOCK_FD" ascii
        $k1 = "pkill -9 -f '.sys_recovery[.]sh' 2>/dev/null; " ascii
        $u1 = "NET_POST_UPDATE" ascii
        $u2 = "/bins/net." ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 2MB and 2 of ($l*) and $e1 and ( $k1 or all of ($u*) )
}

rule NetBot_Kla_Persistence_Artifact
{
    meta:
        description = "On-disk persistence files dropped by net_bot (watchdog script, cron line, init script, systemd unit). For sweeping router/server filesystems, not for the ELF. The later build may keep the watchdog script in /dev/shm or /tmp"
        date = "2026-12-01"
    strings:
        $s1 = /\/(var\/tmp|dev\/shm|tmp)\/\.sys_recovery\.sh/ ascii
        $w1 = "    if ! pgrep -f '/" ascii
        $w2 = "' >/dev/null 2>&1; then" ascii
        $w3 = "    sleep 20" ascii
        $w4 = /\/\.[A-Za-z0-9]{8} net\.[a-z0-9_]{2,8} &/ ascii
        $c1 = /@reboot root \/bin\/sh \/(var\/tmp|dev\/shm|tmp)\/\.sys_recovery\.sh/ ascii
        $d1 = /ExecStart=\/bin\/sh \/(var\/tmp|dev\/shm|tmp)\/\.sys_recovery\.sh/ ascii
        $i1 = "killall .sys_recovery.sh" ascii
    condition:
        filesize < 16KB and uint32(0) != 0x464c457f and ( ( $w1 and $w2 and $w3 and $w4 ) or ( $s1 and ( $c1 or $d1 or $i1 ) ) )
}
