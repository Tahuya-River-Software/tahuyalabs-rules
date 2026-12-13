/*
  stress_agent 7.5Pro DDoS bot, rebuild with the udp_ovh method, and the third revision of its qkuys.sh loader.
  Companion to the rules published with note 001; rule names here are new, so both files can be loaded together.
  The control greeting token is not in this file.
  One build and one loader revision were examined. See note 007 at tahuyalabs.com.
*/

rule StressAgent_Bot_NameTable_v2
{
    meta:
        description = "stress_agent bot: carries both loader naming sets (bot_arm64 and bot_aarch64, bot_i386 and bot_i686 ...) for its kill-older-copies table, plus either the stress_agent service paths an earlier build deletes or the bot's own lock, disguise and check-in strings"
        date = "2026-12-06"
        reference_sha256 = "40bbc15ce6e7c15c4e6e4ac12787096ae6e67dc62ffcf2e35d13b80075a7d9f9"
    strings:
        $n1 = "bot_arm64" ascii fullword
        $n2 = "bot_aarch64" ascii fullword
        $n3 = "bot_i386" ascii fullword
        $n4 = "bot_i686" ascii fullword
        $n5 = "bot_x86-64" ascii fullword
        $n6 = "bot_mips64el" ascii fullword
        $n7 = "bot_s390x" ascii fullword
        $n8 = "bot_armv8l" ascii fullword
        $s1 = "/etc/systemd/system/stress_agent.service" ascii
        $s2 = "/etc/init.d/stress_agent" ascii
        $s3 = "/var/log/stress_agent.log" ascii
        $k1 = ".stress.lock" ascii
        $k2 = "sshd: [core]" ascii
        $k3 = "AGENT %s %s %s" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 2MB and 6 of ($n*) and ( 2 of ($s*) or 2 of ($k*) )
}

rule StressAgent_Bot_UdpOvh_Notrack
{
    meta:
        description = "stress_agent bot with the udp_ovh / udp-ovh method: marks its packets, adds an iptables raw-table NOTRACK rule for the mark, flushes the route cache, and treats .svc-* named processes as its own"
        date = "2026-12-06"
        reference_sha256 = "40bbc15ce6e7c15c4e6e4ac12787096ae6e67dc62ffcf2e35d13b80075a7d9f9"
    strings:
        $i1 = "iptables -t raw -I OUTPUT -m mark --mark 0x%x -j NOTRACK" ascii
        $i2 = "iptables -t raw -D OUTPUT -m mark --mark 0x%x -j NOTRACK" ascii
        $o1 = "udp_ovh" ascii fullword
        $o2 = "udp-ovh" ascii fullword
        $r  = "/proc/sys/net/ipv4/route/flush" ascii
        $a  = "AGENT %s %s %s" ascii
        $l  = ".stress.lock" ascii
        $v  = ".svc-\x00" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 2MB and
        all of ($i*) and 1 of ($o*) and ( $a or $l ) and ( $r or $v )
}

rule BotArch_Svc_InPlace_Upgrade_Sh
{
    meta:
        description = "qkuys.sh third revision: looks for a running .k* / .svc-* / bot_* / stress_agent process, drops the new binary next to it as .svc-new, runs --selftest and starts it"
        date = "2026-12-06"
        reference_sha256 = "02c6cd7f83145d8fff117abb8f2eb323cdf230073b73d3e2e31b1dae5f3c0c8f"
    strings:
        $c1 = ".k*|.svc-*|bot|bot_*|stress_agent)" ascii
        $c2 = "t=\"$d/.svc-new\"" ascii
        $c3 = "find_live_dir" ascii
        $c4 = "--selftest >/dev/null 2>&1" ascii
        $c5 = "/.svc-var" ascii
        $c6 = "/dev/shm/.svc-new" ascii
    condition:
        filesize < 50KB and uint16(0) == 0x2123 and 4 of them
}
