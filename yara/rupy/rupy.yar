/*
  "rupy": an aarch64 DDoS bot seen over ADB in early December 2026 (264,904 bytes,
  static-pie, musl, not stripped, not packed). One program that forks into four parts: bot,
  rival killer, persistence and a "locker". Plain-text control protocol.
  Every string below is the program's own text or a path or name it writes; none is an address,
  a port or a build offset, so the rules should survive a recompile and a change of control host.
  Tested with YARA 4.5.2.
*/

rule Rupy_DDoS_Bot_ELF
{
    meta:
        description = "rupy DDoS bot (ELF, any architecture): own log lines, control-line formats, order names and the names it installs itself under"
        date = "2026-12-13"
        family = "rupy"
    strings:
        // control protocol
        $p1 = "STATS|%d|%d|%llu|%llu|%s\n" ascii
        $p2 = "BOT %s\n" ascii
        // own log lines
        $l1 = "[*] Starting combined botnet modules" ascii
        $l2 = "[KILLER] Botnet killer started. Protecting your bot..." ascii
        $l3 = "[PERSIST] Installing persistence for %s" ascii
        $l4 = "[BOT] delay %ds" ascii
        $l5 = "[ATK] %s %s:%d for %ds" ascii
        // order names that are not common words
        $o1 = "tlsplusbypass" ascii fullword
        $o2 = "home-hold" ascii fullword
        $o3 = "https-ai" ascii fullword
        $o4 = "tcp-home" ascii fullword
        $o5 = "udpspoof" ascii fullword
        // names and paths written to the device
        $w1 = "/tmp/.system-lock/.locked" ascii
        $w2 = "/etc/systemd/system/rupy.service" ascii
        $w3 = "/usr/local/bin/.sysupd" ascii
        $w4 = "/usr/bin/.systemd-update" ascii
        $w5 = "grep -v '@reboot.*rupy'" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 8MB and
        (
            ( $p1 and 2 of ($l*) ) or
            ( 3 of ($l*) and 2 of ($o*) ) or
            ( 1 of ($p*) and 3 of ($o*) and 2 of ($w*) ) or
            ( 4 of ($w*) and 2 of ($o*) )
        )
}

rule Rupy_DDoS_Bot_Dropped_Persistence_Text
{
    meta:
        description = "Text files the rupy bot writes for persistence: its systemd unit, init script, watchdog script, or the cron and profile lines it adds"
        date = "2026-12-13"
        family = "rupy"
        note = "tested only on text rebuilt from the program's templates, not on files taken from a device"
    strings:
        $u1 = "Description=System Update Service" ascii
        $u2 = "RestartSec=60" ascii
        $i1 = "# Provides:          rupy" ascii
        $i2 = "# Short-Description: System daemon" ascii
        $s1 = "if ! pgrep -f \"" ascii
        $s2 = "/bins.sh | sh" ascii
        $s3 = "/usr/local/bin/.sysupd &" ascii
        $c1 = "*/30 * * * * wget -q -O- http://" ascii
    condition:
        filesize < 1MB and uint32(0) != 0x464c457f and
        (
            ( $u1 and $u2 ) or ( $i1 and $i2 ) or ( $s1 and $s2 ) or $s3 or ( $c1 and $s2 )
        )
}
