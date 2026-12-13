/*
  V3G4-style Mirai (files MMaaRRiiOisecTanee.<arch>): table XOR 0x09, credential table XOR 0x37, banner
  xXxSlicexXxxVEGA., shell check /bin/busybox V3G4, control name fearedwashere.redirectme[.]net.
  Byte patterns were checked by substring test against the builds examined; compiles with YARA 4.5. One string was
  removed afterwards and the rule was not re-tested after that edit. No hits on system binaries and libraries.
  See note 004 at tahuyalabs.com.
*/
rule Mirai_V3G4_Slice_ELF
{
    meta:
        description = "V3G4-style Mirai, table XOR 0x09, creds XOR 0x37"
        date = "2026-12-01"
    strings:
        // "xXxSlicexXxxVEGA." ^ 0x09
        $banner = { 71 51 71 5a 65 60 6a 6c 71 51 71 71 5f 4c 4e 48 27 }
        // "/bin/busybox V3G4" ^ 0x09
        $v3g4   = { 26 6b 60 67 26 6b 7c 7a 70 6b 66 71 29 5f 3a 4e 3d }
        // "We got this shit already." ^ 0x09
        $msg    = { 5e 6c 29 6e 66 7d 29 7d 61 60 7a 29 7a 61 60 7d 29 68 65 7b 6c 68 6d 70 27 }
        // "fearedwashere.redirectme.net" ^ 0x09 (campaign-specific C2)
        $c2     = { 6f 6c 68 7b 6c 6d 7e 68 7a 61 6c 7b 6c 27 7b 6c 6d 60 7b 6c 6a 7d 64 6c 27 67 6c 7d }
        $path   = "MMaaRRiiOisecTanee" ascii
        $huawei = "/ctrlt/DeviceUpgrade_1" ascii
    condition:
        uint32(0) == 0x464c457f and filesize < 400KB and
        ( $c2 or 2 of ($banner, $v3g4, $msg) or ($path and $huawei) )
}

rule Mirai_V3G4_Slice_Dropper_Script
{
    meta:
        description = "Shell loader for the V3G4-style Mirai builds (MMaaRRiiOisecTanee.<arch>)"
        date = "2026-12-01"
    strings:
        $name = "MMaaRRiiOisecTanee." ascii
        $dir  = "m4ng0d33w1771nnmnlove" ascii
        $run  = "./lovers lover.ss" ascii
    condition:
        filesize < 20KB and $name and ($dir or $run)
}
