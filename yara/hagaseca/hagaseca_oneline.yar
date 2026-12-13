/*
  Hagaseca / THost9 one-line installer, seen over ADB in early December 2026.
  One shell line carries everything: echo <base64> | base64 -d | sh. The decoded text is one
  obfuscated shell line followed by two gzip members: a zip holding classes.dex, and a start
  script that runs the dex with app_process. The dex fetches thost9.apk and installs it.
  Layers (sha256): stored line b248214e..., decoded text 57215096..., start script 6d4732d5...,
  zip 5e49b43a..., classes.dex 583c1385...
  Three rules: the line (stored or decoded), the start script, the dex. The zip has no rule of
  its own: the dex inside it is deflated.
  Tested with YARA 4.5.2.
*/

rule Hagaseca_OneLine_Installer_ShellLine
{
    meta:
        description = "Hagaseca/THost9 one-line installer as sent over ADB or found in a shell history: self-unpacking text whose first line reads its own input through an octal-quoted /proc path, base64-wrapped or already decoded"
        date = "2026-12-13"
        family = "Hagaseca / THost9"
        layer = "stored shell line and its decoded text"
    strings:
        // $'\57'$'\160'$'\162'$'\157'$'\143'$'\57'$$$'\57'$'\146'$'\144'$'\57'$'\60'  =  /proc/$$/fd/0
        $self_plain = "$'\\57'$'\\160'$'\\162'$'\\157'$'\\143'$'\\57'$$$'\\57'$'\\146'$'\\144'$'\\57'$'\\60'" ascii
        $self_b64   = "$'\\57'$'\\160'$'\\162'$'\\157'$'\\143'$'\\57'$$$'\\57'$'\\146'$'\\144'$'\\57'$'\\60'" base64
        // _a=<octal-quoted digits> _b=<octal-quoted digits> _c=$_c
        $vars_plain = /_a=(\$'\\(6[0-7]|7[01])'){3,7} _b=(\$'\\(6[0-7]|7[01])'){3,7} _c=\$_c /
        $head_plain = "_c=$(base64 $'" ascii
        $head_b64   = "_c=$(base64 $'" base64
        $pipe       = "| base64 -d | sh" ascii
    condition:
        filesize < 200KB and
        (
            ( $self_b64 and $head_b64 and $pipe ) or
            ( $self_plain and $head_plain in (0..64) and $vars_plain )
        )
}

rule Hagaseca_OneLine_Installer_StartScript
{
    meta:
        description = "Start script of the Hagaseca/THost9 one-line installer: picks a writable folder, unpacks the dex under the name tc9i and runs com.hagaseca.tc9_installer.Main with app_process"
        date = "2026-12-13"
        family = "Hagaseca / THost9"
        layer = "start script (second gzip member of the decoded text)"
    strings:
        $mc   = "mc=com.hagaseca.tc9_installer.Main" ascii
        $on   = "on=tc9i" ascii
        $env  = "export ANDROID_DATA=\"$base\" CLASSPATH=\"$base/$on\"" ascii
        $cut  = "| base64 -d | tail -c $_a | dd bs=1 count=$_b | gzip -d > \"$CLASSPATH\"" ascii
        $run  = "app_process . \"$mc\" \"$@\"" ascii
        $fail = "cant write anywhere :(" ascii
        $kill = "grep -a \"$mc\" /proc/*/cmdline | grep -v self" ascii
    condition:
        filesize < 100KB and ( $mc or 4 of them )
}

rule Hagaseca_OneLine_Installer_Dex
{
    meta:
        description = "Dex of the Hagaseca/THost9 one-line installer (com.hagaseca.tc9_installer.Main, helper package tc9i): fetches thost9.apk from the family's /ws endpoint and installs it; texts are byte arrays with a one-byte XOR key in front"
        date = "2026-12-13"
        family = "Hagaseca / THost9"
        layer = "classes.dex inside the zip (first gzip member of the decoded text)"
    strings:
        $cls  = "Lcom/hagaseca/tc9_installer/Main;" ascii
        $pkg  = "Ltc9i/" ascii
        $x_inst = "cat .th9 | %s install -r -g -S %s;rm .th9" xor(0x01-0xff)
        $x_path = "/data/data/com.android.shell/tc9i/tc9i" xor(0x01-0xff)
        $x_apk  = "thost9.apk" xor(0x01-0xff)
        $x_url  = "test.hagaseca.com/ws" xor(0x01-0xff)
        $x_hdr  = "hg-token" xor(0x01-0xff)
        $x_pkg  = "com.hagaseca.thost9" xor(0x01-0xff)
    condition:
        uint32(0) == 0x0a786564 and filesize < 2MB and
        (
            ( $cls and $pkg ) or
            ( ( $x_inst or $x_path ) and 2 of ($x_apk, $x_url, $x_hdr, $x_pkg) )
        )
}
