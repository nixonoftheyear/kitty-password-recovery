<#
.SYNOPSIS
    Recovers the stored plaintext passwords of KiTTY saved sessions.

.DESCRIPTION
    KiTTY (a PuTTY fork) stores each session password ENCRYPTED in the Windows
    registry (Blowfish + base64 + an XOR "MASKPASS" layer), so you cannot simply
    read it back from the registry.

    This script does NOT reimplement KiTTY's decryption. Instead it leverages a
    built-in debug behaviour of KiTTY itself: if a file named "kitty.password"
    exists in KiTTY's working directory, KiTTY writes the DECRYPTED password into
    that file every time a session is loaded (see DebugGetPassword() in KiTTY's
    settings.c).

    For every saved session the script:
        1. Creates an empty "kitty.password" file in a temporary working dir.
        2. Launches a fresh KiTTY instance from that directory.
        3. Uses read-only Win32 window messages to select the session in the
           "Saved Sessions" list and click "Load" (KiTTY decrypts internally).
        4. Reads the decrypted password back from "kitty.password".
        5. Closes that KiTTY instance.

    Your saved sessions are never modified. The temporary "kitty.password" file
    (which contains plaintext) is deleted at the end.

.PARAMETER KittyExe
    Full path to the KiTTY executable. If omitted, the script tries a few common
    locations and falls back to any "kitty*.exe" found under Program Files.

.PARAMETER SessionName
    Optional wildcard filter. Only sessions whose name matches are processed.
    Example: -SessionName "DEV_*"

.PARAMETER OutFile
    Optional path to write the results to (WARNING: plaintext passwords!).

.PARAMETER LoadWaitMs
    Milliseconds to wait after clicking "Load" before reading the file.
    Increase on slow machines. Default: 700.

.EXAMPLE
    .\Get-KiTTYPasswords.ps1

.EXAMPLE
    .\Get-KiTTYPasswords.ps1 -SessionName "DEV_*" -OutFile "$env:USERPROFILE\Desktop\kitty.txt"

.NOTES
    Only recovers passwords you already own. Windows only. Registry storage mode
    (the default for KiTTY). Run as the same Windows user that saved the sessions.
#>
[CmdletBinding()]
param(
    [string] $KittyExe,
    [string] $SessionName = "*",
    [string] $OutFile,
    [int]    $LoadWaitMs = 700
)

$ErrorActionPreference = "Stop"
$RegBase = "HKCU:\Software\9bis.com\KiTTY\Sessions"

# --- Locate the KiTTY executable -------------------------------------------
function Resolve-KittyExe {
    param([string] $Explicit)
    if ($Explicit) {
        if (Test-Path $Explicit) { return (Resolve-Path $Explicit).Path }
        throw "KiTTY executable not found at: $Explicit"
    }
    $candidates = @(
        "C:\Program Files\KiTTY\kitty.exe",
        "C:\Program Files (x86)\KiTTY\kitty.exe",
        "$env:USERPROFILE\Desktop\kitty.exe"
    )
    foreach ($c in $candidates) { if (Test-Path $c) { return $c } }
    foreach ($root in @("C:\Program Files\KiTTY", "C:\Program Files (x86)\KiTTY")) {
        if (Test-Path $root) {
            $found = Get-ChildItem -Path $root -Filter "kitty*.exe" -File -ErrorAction SilentlyContinue |
                     Select-Object -First 1
            if ($found) { return $found.FullName }
        }
    }
    throw "Could not locate a KiTTY executable. Pass one with -KittyExe."
}

# --- Win32 interop (read-only window automation) ---------------------------
if (-not ("KWin" -as [type])) {
Add-Type @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public class KWin {
    public delegate bool EnumProc(IntPtr h, IntPtr l);

    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr h, EnumProc cb, IntPtr l);
    [DllImport("user32.dll")] public static extern int GetClassName(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Auto)] public static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Ansi, EntryPoint="SendMessageA")] public static extern int SendMsgInt(IntPtr h, int msg, int w, int l);
    [DllImport("user32.dll", CharSet=CharSet.Ansi, EntryPoint="SendMessageA")] public static extern int SendMsgStr(IntPtr h, int msg, int w, string l);

    // Find a top-level window by class name that belongs to a given process id.
    public static IntPtr FindTopByClassAndPid(string cls, int pid) {
        IntPtr found = IntPtr.Zero;
        EnumWindows((h, l) => {
            StringBuilder sb = new StringBuilder(256);
            GetClassName(h, sb, 256);
            if (sb.ToString() == cls) {
                uint p; GetWindowThreadProcessId(h, out p);
                if ((int)p == pid) { found = h; return false; }
            }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    public static IntPtr[] Children(IntPtr top) {
        List<IntPtr> list = new List<IntPtr>();
        EnumChildWindows(top, (h, x) => { list.Add(h); return true; }, IntPtr.Zero);
        return list.ToArray();
    }

    public static string ClassOf(IntPtr h) {
        StringBuilder sb = new StringBuilder(256);
        GetClassName(h, sb, 256);
        return sb.ToString();
    }

    public static string TextOf(IntPtr h) {
        StringBuilder sb = new StringBuilder(1024);
        GetWindowText(h, sb, 1024);
        return sb.ToString();
    }
}
"@
}

# Win32 / control message constants
$LB_FINDSTRINGEXACT = 0x01A2
$LB_SETCURSEL       = 0x0186
$BM_CLICK           = 0x00F5

# --- Enumerate saved sessions from the registry ----------------------------
function Get-KittySessions {
    if (-not (Test-Path $RegBase)) {
        throw "No KiTTY sessions found in the registry ($RegBase). Is KiTTY using registry storage?"
    }
    Get-ChildItem $RegBase | ForEach-Object {
        $name  = [System.Uri]::UnescapeDataString($_.PSChildName)
        $props = Get-ItemProperty -Path $_.PSPath
        [pscustomobject]@{
            Name     = $name
            Host     = $props.HostName
            User     = $props.UserName
            Port     = $props.PortNumber
            HasPass  = -not [string]::IsNullOrEmpty($props.Password)
        }
    } | Where-Object { $_.Name -ne "Default Settings" }
}

# --- Recover a single password via the kitty.password debug file -----------
function Get-OnePassword {
    param(
        [string] $Session,
        [string] $Exe,
        [string] $WorkDir,
        [int]    $WaitMs
    )

    $pwFile = Join-Path $WorkDir "kitty.password"
    Set-Content -Path $pwFile -Value "" -NoNewline   # must exist (can be empty)

    $proc = Start-Process -FilePath $Exe -WorkingDirectory $WorkDir -PassThru
    try {
        # Wait for the configuration window of THIS instance.
        $top = [IntPtr]::Zero
        for ($i = 0; $i -lt 40 -and $top -eq [IntPtr]::Zero; $i++) {
            Start-Sleep -Milliseconds 250
            $top = [KWin]::FindTopByClassAndPid("PuTTYConfigBox", $proc.Id)
        }
        if ($top -eq [IntPtr]::Zero) { return "<no config window>" }

        # The Session panel is shown at startup: find the sessions ListBox and Load
        # button. Controls may not exist the instant the window appears, so retry.
        $listBox = [IntPtr]::Zero
        $loadBtn = [IntPtr]::Zero
        for ($t = 0; $t -lt 20; $t++) {
            foreach ($c in [KWin]::Children($top)) {
                $cls = [KWin]::ClassOf($c)
                if ($cls -eq "ListBox" -and $listBox -eq [IntPtr]::Zero) { $listBox = $c }
                if ($cls -eq "Button") {
                    $label = ([KWin]::TextOf($c)) -replace "&", ""
                    if ($label -eq "Load") { $loadBtn = $c }
                }
            }
            if ($listBox -ne [IntPtr]::Zero -and $loadBtn -ne [IntPtr]::Zero) { break }
            Start-Sleep -Milliseconds 200
        }
        if ($listBox -eq [IntPtr]::Zero -or $loadBtn -eq [IntPtr]::Zero) { return "<controls not found>" }

        # Select the session in the list and click Load (KiTTY decrypts internally).
        $idx = [KWin]::SendMsgStr($listBox, $LB_FINDSTRINGEXACT, -1, $Session)
        if ($idx -lt 0) { return "<not in list>" }
        [void][KWin]::SendMsgInt($listBox, $LB_SETCURSEL, $idx, 0)
        Start-Sleep -Milliseconds 150
        [void][KWin]::SendMsgInt($loadBtn, $BM_CLICK, 0, 0)
        Start-Sleep -Milliseconds $WaitMs

        # Read the decrypted password KiTTY wrote into kitty.password.
        $pass = $null
        if (Test-Path $pwFile) {
            foreach ($line in (Get-Content $pwFile)) {
                if ($line -like "pass=*") { $pass = $line.Substring(5) }
            }
        }
        if ($null -eq $pass) { return "<no password stored>" }
        return $pass
    }
    finally {
        try { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue } catch {}
        Remove-Item -Path $pwFile -Force -ErrorAction SilentlyContinue
    }
}

# --- Main ------------------------------------------------------------------
$exe = Resolve-KittyExe -Explicit $KittyExe
Write-Host "Using KiTTY: $exe" -ForegroundColor Cyan

$sessions = Get-KittySessions | Where-Object { $_.Name -like $SessionName } | Sort-Object Name
if (-not $sessions) { Write-Warning "No matching sessions."; return }

$workDir = Join-Path ([System.IO.Path]::GetTempPath()) ("kitty_pwrec_" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $workDir | Out-Null

$results = @()
try {
    foreach ($s in $sessions) {
        Write-Host ("Loading session '{0}' ..." -f $s.Name)
        $pw = Get-OnePassword -Session $s.Name -Exe $exe -WorkDir $workDir -WaitMs $LoadWaitMs
        $results += [pscustomobject]@{
            Session  = $s.Name
            Host     = $s.Host
            Port     = $s.Port
            User     = $s.User
            Password = $pw
        }
    }
}
finally {
    Remove-Item -Path $workDir -Recurse -Force -ErrorAction SilentlyContinue
}

$results | Format-Table -AutoSize

if ($OutFile) {
    $lines = @("KiTTY recovered sessions - $(Get-Date -Format 'yyyy-MM-dd HH:mm')",
               "WARNING: this file contains PLAINTEXT passwords.",
               ("=" * 60), "")
    foreach ($r in $results) {
        $lines += "Session  : $($r.Session)"
        $lines += "Host     : $($r.Host)"
        $lines += "Port     : $($r.Port)"
        $lines += "User     : $($r.User)"
        $lines += "Password : $($r.Password)"
        $lines += ("-" * 60)
    }
    Set-Content -Path $OutFile -Value $lines -Encoding UTF8
    Write-Host "Saved to: $OutFile" -ForegroundColor Yellow
}
