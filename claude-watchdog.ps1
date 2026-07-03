<#
================================================================================
 Claude Code Rate-Limit Auto-Continue Watchdog (claude-watchdog)
================================================================================
 What it does:
   1. Continuously monitors all running claude.exe sessions on this machine
   2. Detects "rate limit hit" by reading session logs
      (~/.claude/projects/<project>/<session>.jsonl)
   3. Parses the reset time, then waits until [reset time + safety margin (default 5 min)]
   4. Injects "continue" + Enter into the stuck CMD consoles via
      Win32 AttachConsole + WriteConsoleInput, so they resume automatically
      (no need to steal foreground focus; works with --dangerously-skip-permissions)

 Usage:
   Double-click start-watchdog.bat   OR
   pwsh/powershell -ExecutionPolicy Bypass -File claude-watchdog.ps1

 Internal mode (automated, do not use manually): -InjectPid <pid> -InjectText <text>
================================================================================
#>

[CmdletBinding()]
param(
    # ---- Tunable settings ----
    [int]    $PollSeconds         = 20,          # Polling interval in seconds
    [int]    $SafetyMarginMinutes = 5,           # Extra minutes to wait after the reset time
    [string] $ResumeText          = 'continue',  # Text injected into stuck sessions
    [int]    $FreshWindowMinutes  = 360,         # Only act on limit events newer than this many minutes (covers full 5-hour window)

    # ---- Self-test mode: verify environment and injection mechanism ----
    [switch] $SelfTest,

    # ---- Internal parameter: injection subprocess mode (do not use manually) ----
    [int]    $InjectPid  = 0,
    [string] $InjectText = ''
)

$ErrorActionPreference = 'Stop'

# ============================================================================
#  Win32 Native Wrappers (PEB-based CWD reading + console input injection)
# ============================================================================
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

namespace CW {

[StructLayout(LayoutKind.Sequential)]
public struct PROCESS_BASIC_INFORMATION {
    public IntPtr ExitStatus;
    public IntPtr PebBaseAddress;
    public IntPtr AffinityMask;
    public IntPtr BasePriority;
    public IntPtr UniqueProcessId;
    public IntPtr InheritedFromUniqueProcessId;
}

[StructLayout(LayoutKind.Sequential)]
public struct KEY_EVENT_RECORD {
    public int    bKeyDown;          // BOOL
    public ushort wRepeatCount;
    public ushort wVirtualKeyCode;
    public ushort wVirtualScanCode;
    public ushort UnicodeChar;       // union uChar (WCHAR)
    public uint   dwControlKeyState;
}

[StructLayout(LayoutKind.Explicit)]
public struct INPUT_RECORD {
    [FieldOffset(0)] public ushort EventType;       // KEY_EVENT = 1
    [FieldOffset(4)] public KEY_EVENT_RECORD KeyEvent;
}

public static class P {
    [DllImport("ntdll.dll")]
    static extern int NtQueryInformationProcess(IntPtr h, int cls, ref PROCESS_BASIC_INFORMATION pbi, int len, out int ret);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern IntPtr OpenProcess(int access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool ReadProcessMemory(IntPtr h, IntPtr baseAddr, byte[] buf, int size, out int read);

    [DllImport("kernel32.dll", SetLastError=true)] static extern bool AttachConsole(int pid);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool FreeConsole();
    [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr GetStdHandle(int n);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool WriteConsoleInput(IntPtr h, INPUT_RECORD[] buf, uint len, out uint written);
    [DllImport("user32.dll")] static extern short VkKeyScan(char c);

    const int PROCESS_QUERY_INFORMATION = 0x0400;
    const int PROCESS_VM_READ           = 0x0010;
    const int STD_INPUT_HANDLE          = -10;
    const ushort KEY_EVENT              = 1;

    // Read the current working directory of a target process (via PEB -> ProcessParameters -> CurrentDirectory)
    public static string GetCwd(int pid) {
        IntPtr h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
        if (h == IntPtr.Zero) return null;
        try {
            var pbi = new PROCESS_BASIC_INFORMATION();
            int rl;
            if (NtQueryInformationProcess(h, 0, ref pbi, Marshal.SizeOf(pbi), out rl) != 0) return null;
            IntPtr peb = pbi.PebBaseAddress;
            IntPtr pp  = ReadPtr(h, IntPtr.Add(peb, 0x20));        // PEB->ProcessParameters (x64)
            if (pp == IntPtr.Zero) return null;
            ushort len = ReadU16(h, IntPtr.Add(pp, 0x38));         // CurrentDirectory.DosPath.Length
            IntPtr buf = ReadPtr(h, IntPtr.Add(pp, 0x40));         // CurrentDirectory.DosPath.Buffer
            if (len == 0 || buf == IntPtr.Zero) return null;
            byte[] data = new byte[len];
            int got;
            if (!ReadProcessMemory(h, buf, data, len, out got) || got < len) return null;
            return Encoding.Unicode.GetString(data, 0, len);
        } finally { CloseHandle(h); }
    }

    static IntPtr ReadPtr(IntPtr h, IntPtr addr) {
        byte[] b = new byte[8]; int r;
        if (!ReadProcessMemory(h, addr, b, 8, out r) || r < 8) return IntPtr.Zero;
        return (IntPtr)BitConverter.ToInt64(b, 0);
    }
    static ushort ReadU16(IntPtr h, IntPtr addr) {
        byte[] b = new byte[2]; int r;
        if (!ReadProcessMemory(h, addr, b, 2, out r) || r < 2) return 0;
        return BitConverter.ToUInt16(b, 0);
    }

    // Inject a string (with optional Enter) into the input buffer of the console hosting the target pid
    public static string Inject(int pid, string text, bool enter) {
        FreeConsole();                                  // Detach from our own console first
        if (!AttachConsole(pid))
            return "AttachConsole failed: " + Marshal.GetLastWin32Error();
        try {
            IntPtr hIn = GetStdHandle(STD_INPUT_HANDLE);
            var recs = new System.Collections.Generic.List<INPUT_RECORD>();
            foreach (char c in text) AddChar(recs, c, (ushort)(VkKeyScan(c) & 0xff));
            if (enter) AddChar(recs, '\r', 0x0D);       // VK_RETURN
            INPUT_RECORD[] arr = recs.ToArray();
            uint written;
            bool ok = WriteConsoleInput(hIn, arr, (uint)arr.Length, out written);
            if (!ok) return "WriteConsoleInput failed: " + Marshal.GetLastWin32Error();
            return "OK:" + written;
        } finally { FreeConsole(); }
    }

    static void AddChar(System.Collections.Generic.List<INPUT_RECORD> list, char c, ushort vk) {
        var down = new INPUT_RECORD { EventType = KEY_EVENT,
            KeyEvent = new KEY_EVENT_RECORD { bKeyDown = 1, wRepeatCount = 1,
                wVirtualKeyCode = vk, wVirtualScanCode = 0, UnicodeChar = (ushort)c, dwControlKeyState = 0 } };
        var up = down; up.KeyEvent.bKeyDown = 0;
        list.Add(down); list.Add(up);
    }
}

}
'@

try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

# ============================================================================
#  Injection subprocess mode: spawned by the main loop via Start-Process,
#  performs the injection, then exits.
# ============================================================================
if ($InjectPid -ne 0) {
    $marker = Join-Path $env:TEMP ("cw_inject_{0}.result" -f $InjectPid)
    Set-Content -LiteralPath $marker -Value 'STARTED' -Encoding UTF8 -ErrorAction SilentlyContinue
    try {
        $r = [CW.P]::Inject($InjectPid, $InjectText, $true)
    } catch {
        $r = 'EXCEPTION: ' + $_.Exception.Message
    }
    # Write result to a temp file so the parent process can read it
    Set-Content -LiteralPath $marker -Value $r -Encoding UTF8 -ErrorAction SilentlyContinue
    return
}

# ============================================================================
#  Helper functions
# ============================================================================
function Write-Log { param([string]$Msg,[string]$Color='Gray')
    Write-Host ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $Msg) -ForegroundColor $Color
}

$ProjectsRoot = Join-Path $env:USERPROFILE '.claude\projects'

# Convert a working directory path to a Claude project directory name
# (replaces every non-alphanumeric character with '-')
function ConvertTo-ProjectDir { param([string]$Cwd)
    $clean = $Cwd.TrimEnd('\','/')
    return ($clean -replace '[^A-Za-z0-9]','-')
}

# Parse "resets 5am (Asia/Shanghai)" / "resets 11:30pm" into the next local datetime at that time
function Resolve-ResetTime { param([string]$Text)
    if ($Text -notmatch 'reset[s]?\s+(\d{1,2})(?::(\d{2}))?\s*(am|pm)?') { return $null }
    $h = [int]$Matches[1]
    $m = if ($Matches[2]) { [int]$Matches[2] } else { 0 }
    $ap = if ($Matches[3]) { $Matches[3].ToLower() } else { '' }
    if ($ap -eq 'pm' -and $h -lt 12) { $h += 12 }
    if ($ap -eq 'am' -and $h -eq 12) { $h = 0 }
    if ($h -gt 23) { return $null }
    $now = Get-Date
    $t = Get-Date -Hour $h -Minute $m -Second 0
    if ($t -le $now) { $t = $t.AddDays(1) }   # Already past -> use tomorrow's time
    return $t
}

# Extract the plain text of a log record's message. `content` may be a bare string or an
# array of blocks (each block a string, a {text=...}, or a tool_result {content=...}).
function Get-MessageText { param($Record)
    $c = $Record.message.content
    if ($null -eq $c) { return '' }
    if ($c -is [string]) { return $c }
    return (@($c | ForEach-Object {
        if ($_ -is [string])          { $_ }
        elseif ($null -ne $_.text)    { $_.text }
        elseif ($_.content -is [string]) { $_.content }
    }) -join ' ')
}

# 'user'-type records that are auto-generated and must NOT be mistaken for real manual input:
#   <task-notification>    background-task completion notices
#   <local-command-std*>   slash-command output echoed back into the log
#   <command-name/...>     slash-command invocation echo
$script:AutoUserMarkers = '<task-notification>|<local-command-stdout>|<local-command-stderr>|<command-name>|<command-message>|<command-args>'

# Read the tail of a session .jsonl and return the newest timestamp found INSIDE the file
# content (NOT the filesystem mtime). Claude sometimes appends timestamp-less records
# (last-prompt, mode, permission-mode, file-history-snapshot, ...) to old, inactive session
# files, which pushes their mtime ahead of the session that is genuinely stuck. Ranking by
# the newest in-content timestamp keeps the watchdog pointed at the right file.
function Get-LastContentTimestamp { param([string]$JsonlPath)
    $tail = Get-Content -LiteralPath $JsonlPath -Tail 30 -Encoding UTF8 -ErrorAction SilentlyContinue
    $max = [datetime]::MinValue
    if (-not $tail) { return $max }
    foreach ($line in $tail) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try { $o = $line | ConvertFrom-Json } catch { continue }
        if ($o.timestamp) {
            try { $ts = [datetime]::Parse($o.timestamp).ToUniversalTime(); if ($ts -gt $max) { $max = $ts } } catch {}
        }
    }
    return $max
}

# Pick the session .jsonl whose CONTENT was updated most recently. Primary sort key is the
# newest in-content timestamp; filesystem mtime is only a tiebreaker (ties, or files whose
# tail has no timestamped records). Returns a FileInfo or $null.
function Select-ActiveJsonl { param([string]$Dir)
    $files = @(Get-ChildItem -LiteralPath $Dir -Filter *.jsonl -ErrorAction SilentlyContinue)
    if ($files.Count -eq 0) { return $null }
    return $files |
        Sort-Object -Property `
            @{ Expression = { Get-LastContentTimestamp $_.FullName }; Descending = $true }, `
            @{ Expression = { $_.LastWriteTime }; Descending = $true } |
        Select-Object -First 1
}

# Read the tail of a session .jsonl and determine if it is stuck on a rate limit.
# Returns: $null  OR  @{ LimitTs=[datetime]; ResetTime=[datetime]/$null; IsMonthly=$bool; Text=string }
function Get-StuckInfo { param([string]$JsonlPath)
    $tail = Get-Content -LiteralPath $JsonlPath -Tail 30 -Encoding UTF8 -ErrorAction SilentlyContinue
    if (-not $tail) { return $null }

    $lastUserTs   = [datetime]::MinValue
    $limit        = $null
    foreach ($line in $tail) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try { $o = $line | ConvertFrom-Json } catch { continue }
        $ts = [datetime]::MinValue
        if ($o.timestamp) { try { $ts = [datetime]::Parse($o.timestamp).ToLocalTime() } catch {} }

        # Real user input (non-meta) after the limit means the user already resumed manually.
        # But some 'user'-type records are auto-generated (background-task notifications,
        # slash-command echoes / output) — those must NOT count as manual recovery, or we'd
        # abandon the wait and never auto-continue. Skip records carrying those markers.
        if ($o.type -eq 'user' -and -not $o.isMeta) {
            $utxt = Get-MessageText $o
            if ($utxt -notmatch $script:AutoUserMarkers) {
                if ($ts -gt $lastUserTs) { $lastUserTs = $ts }
            }
        }

        if ($o.isApiErrorMessage -eq $true) {
            $txt = ''
            $c = $o.message.content
            if ($c -is [string]) { $txt = $c }
            elseif ($c) { $txt = ($c | ForEach-Object { $_.text }) -join ' ' }
            if ($txt -match "hit your (org's )?.*limit|usage limit|limit .* reset|reset[s]? \d") {
                $limit = @{ Ts = $ts; Text = $txt }
            }
        }
    }

    if (-not $limit) { return $null }
    if ($limit.Ts -le $lastUserTs) { return $null }      # User sent a message after the limit -> no longer stuck

    $isMonthly = $limit.Text -match 'monthly'
    return @{
        LimitTs   = $limit.Ts
        ResetTime = if ($isMonthly) { $null } else { Resolve-ResetTime $limit.Text }
        IsMonthly = $isMonthly
        Text      = $limit.Text.Trim()
    }
}

# Enumerate all running claude.exe processes and return those stuck on a rate limit
function Get-StuckSessions {
    $result = @()
    $procs = Get-CimInstance Win32_Process -Filter "Name='claude.exe'" -ErrorAction SilentlyContinue
    foreach ($p in $procs) {
        $cwd = $null
        try { $cwd = [CW.P]::GetCwd([int]$p.ProcessId) } catch {}
        if (-not $cwd) { continue }
        $dir = Join-Path $ProjectsRoot (ConvertTo-ProjectDir $cwd)
        if (-not (Test-Path -LiteralPath $dir)) { continue }
        $jsonl = Select-ActiveJsonl $dir
        if (-not $jsonl) { continue }
        $info = Get-StuckInfo $jsonl.FullName
        if ($info) {
            $info.Pid     = [int]$p.ProcessId
            $info.Cwd     = $cwd.TrimEnd('\','/')
            $info.Session = $jsonl.BaseName
            $result += [pscustomobject]$info
        }
    }
    return $result
}

# Capture the PowerShell host executable path before $PID can be shadowed by a function parameter
$script:PSExe = (Get-Process -Id $PID).Path

# Spawn an injection subprocess to send ResumeText + Enter to a target pid
function Invoke-Resume { param([int]$TargetPid,[string]$Text)
    $marker = Join-Path $env:TEMP ("cw_inject_{0}.result" -f $TargetPid)
    Remove-Item -LiteralPath $marker -ErrorAction SilentlyContinue
    # Script path may contain spaces; quote it explicitly (Start-Process won't auto-quote array elements)
    $argLine = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -InjectPid {1} -InjectText "{2}"' -f $PSCommandPath, $TargetPid, $Text
    Start-Process -FilePath $script:PSExe -ArgumentList $argLine -WindowStyle Hidden -Wait
    if (Test-Path -LiteralPath $marker) {
        return (Get-Content -LiteralPath $marker -Raw).Trim()
    }
    return 'no-result'
}

# ============================================================================
#  Self-test mode
# ============================================================================
if ($SelfTest) {
    Write-Host ''
    Write-Host '=== Self-test 1/4: C# native wrapper compilation ===' -ForegroundColor Cyan
    Write-Host '  OK (Add-Type successfully loaded [CW.P])' -ForegroundColor Green

    Write-Host ''
    Write-Host '=== Self-test 2/4: Read CWD and session state of running claude.exe processes ===' -ForegroundColor Cyan
    $procs = @(Get-CimInstance Win32_Process -Filter "Name='claude.exe'" -ErrorAction SilentlyContinue)
    if ($procs.Count -eq 0) { Write-Host '  (No claude.exe processes running)' -ForegroundColor DarkGray }
    foreach ($p in $procs) {
        $cwd = $null; try { $cwd = [CW.P]::GetCwd([int]$p.ProcessId) } catch {}
        if (-not $cwd) { Write-Host ("  PID {0}: unable to read working directory" -f $p.ProcessId) -ForegroundColor Red; continue }
        $dir = Join-Path $ProjectsRoot (ConvertTo-ProjectDir $cwd)
        $exists = Test-Path -LiteralPath $dir
        Write-Host ("  PID {0}" -f $p.ProcessId) -ForegroundColor White
        Write-Host ("     cwd         : {0}" -f $cwd.TrimEnd('\','/')) -ForegroundColor Gray
        Write-Host ("     project dir : {0}  [{1}]" -f $dir, $(if($exists){'found'}else{'not found'})) -ForegroundColor $(if($exists){'Green'}else{'Yellow'})
        if ($exists) {
            $j = Select-ActiveJsonl $dir
            if ($j) {
                $info = Get-StuckInfo $j.FullName
                if ($info) { Write-Host ("     status      : stuck on rate limit -> {0}" -f $info.Text) -ForegroundColor Yellow }
                else       { Write-Host  "     status      : OK (not stuck)" -ForegroundColor Green }
            }
        }
    }

    Write-Host ''
    Write-Host '=== Self-test 3/4: Keystroke injection (into a throwaway process, not your claude) ===' -ForegroundColor Cyan
    $sentinel = 'CW_INJECT_TEST_OK'
    $outFile  = Join-Path $env:TEMP 'cw_selftest_out.txt'
    Remove-Item -LiteralPath $outFile -ErrorAction SilentlyContinue
    $dummyCmd = "`$x = Read-Host; Set-Content -LiteralPath '$outFile' -Value `$x -Encoding UTF8"
    $dummy = Start-Process -FilePath $script:PSExe `
        -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-Command', $dummyCmd) `
        -WindowStyle Hidden -PassThru
    Start-Sleep -Milliseconds 1200      # Wait for Read-Host to be ready
    $res = Invoke-Resume -TargetPid $dummy.Id -Text $sentinel
    Start-Sleep -Milliseconds 800
    $got = if (Test-Path -LiteralPath $outFile) { (Get-Content -LiteralPath $outFile -Raw).Trim() } else { '' }
    if (-not $dummy.HasExited) { $dummy | Stop-Process -Force -ErrorAction SilentlyContinue }
    if ($got -eq $sentinel) { Write-Host ("  OK injection succeeded, target received: '{0}'  (Inject returned {1})" -f $got, $res) -ForegroundColor Green }
    else                    { Write-Host ("  FAILED! Expected '{0}' got '{1}'  (Inject returned {2})" -f $sentinel, $got, $res) -ForegroundColor Red }

    Write-Host ''
    Write-Host '=== Self-test 4/4: Rate-limit detection and reset-time parsing (synthetic session) ===' -ForegroundColor Cyan
    $tdir = Join-Path $env:TEMP 'cw_parsetest'; New-Item -ItemType Directory -Force -Path $tdir | Out-Null
    $nowIso  = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $latIso  = (Get-Date).ToUniversalTime().AddSeconds(30).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $limitLine = @{ type='assistant'; isApiErrorMessage=$true; timestamp=$nowIso;
        message=@{ role='assistant'; model='<synthetic>'; content=@(@{ type='text'; text="You've hit your limit $([char]0x00B7) resets 5am (Asia/Shanghai)" }) } } | ConvertTo-Json -Compress -Depth 6
    $userLine  = @{ type='user'; isMeta=$false; timestamp=$latIso; message=@{ role='user'; content='continue' } } | ConvertTo-Json -Compress -Depth 6

    # 4a: Rate limit only -> should detect as stuck and parse a reset time
    $f1 = Join-Path $tdir 'stuck.jsonl'; Set-Content -LiteralPath $f1 -Value $limitLine -Encoding UTF8
    $i1 = Get-StuckInfo $f1
    if ($i1 -and -not $i1.IsMonthly -and $i1.ResetTime) {
        Write-Host ("  OK detected as stuck, reset time parsed as {0} (local)" -f $i1.ResetTime.ToString('MM-dd HH:mm')) -ForegroundColor Green
    } else { Write-Host ("  FAILED! Could not detect rate limit (info={0})" -f ($i1 | Out-String).Trim()) -ForegroundColor Red }

    # 4b: User message after the limit -> should NOT be considered stuck
    $f2 = Join-Path $tdir 'resumed.jsonl'; Set-Content -LiteralPath $f2 -Value @($limitLine,$userLine) -Encoding UTF8
    $i2 = Get-StuckInfo $f2
    if (-not $i2) { Write-Host "  OK correctly identified as 'not stuck' when user already resumed" -ForegroundColor Green }
    else          { Write-Host "  FAILED! Reported stuck even though user resumed after the limit" -ForegroundColor Red }

    # 4c: Auto-generated 'user' records (task notifications, slash-command output) after the
    #     limit must NOT be treated as manual recovery -> should STILL be stuck
    $autoNote = @{ type='user'; isMeta=$false; timestamp=$latIso; message=@{ role='user'; content='<task-notification>bg task finished</task-notification>' } } | ConvertTo-Json -Compress -Depth 6
    $autoCmd  = @{ type='user'; isMeta=$false; timestamp=$latIso; message=@{ role='user'; content=@(@{ type='text'; text='<local-command-stdout>ok</local-command-stdout>' }) } } | ConvertTo-Json -Compress -Depth 6
    $f3 = Join-Path $tdir 'autouser.jsonl'; Set-Content -LiteralPath $f3 -Value @($limitLine,$autoNote,$autoCmd) -Encoding UTF8
    $i3 = Get-StuckInfo $f3
    if ($i3) { Write-Host "  OK auto-generated user records ignored, still detected as stuck" -ForegroundColor Green }
    else     { Write-Host "  FAILED! Auto-generated user record was mistaken for manual recovery" -ForegroundColor Red }

    # 4d: A real limit followed by many timestamp-less junk records must stay within the
    #     detection window (widened from 12 to 30 lines) -> should STILL be stuck
    $junk = @(1..20 | ForEach-Object { @{ type='file-history-snapshot'; messageId="m$_" } | ConvertTo-Json -Compress -Depth 4 })
    $f4 = Join-Path $tdir 'buried.jsonl'; Set-Content -LiteralPath $f4 -Value (@($limitLine) + $junk) -Encoding UTF8
    $i4 = Get-StuckInfo $f4
    if ($i4) { Write-Host "  OK limit message still found despite 20 trailing timestamp-less records" -ForegroundColor Green }
    else     { Write-Host "  FAILED! Limit message pushed out of the detection window by junk records" -ForegroundColor Red }

    # 4e: File selection must follow the newest IN-CONTENT timestamp, not filesystem mtime.
    #     Simulate Claude appending timestamp-less records to an OLD, resumed session (which
    #     bumps its mtime) while a NEWER session is genuinely stuck.
    $seldir = Join-Path $tdir 'select'; New-Item -ItemType Directory -Force -Path $seldir | Out-Null
    $stuckIso = (Get-Date).ToUniversalTime().AddSeconds(60).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $stuckLimit = @{ type='assistant'; isApiErrorMessage=$true; timestamp=$stuckIso;
        message=@{ role='assistant'; content=@(@{ type='text'; text="You've hit your limit $([char]0x00B7) resets 5am (Asia/Shanghai)" }) } } | ConvertTo-Json -Compress -Depth 6
    $fStuck = Join-Path $seldir 'newer-stuck.jsonl'; Set-Content -LiteralPath $fStuck -Value $stuckLimit -Encoding UTF8
    $fOld   = Join-Path $seldir 'older-resumed.jsonl'
    Set-Content -LiteralPath $fOld -Value (@($limitLine,$userLine) + $junk[0]) -Encoding UTF8   # content ts = now+30s, older than stuck (now+60s)
    # Push the OLD file's mtime ahead of the stuck file (as a timestamp-less append would)
    (Get-Item -LiteralPath $fStuck).LastWriteTime = (Get-Date)
    (Get-Item -LiteralPath $fOld).LastWriteTime   = (Get-Date).AddHours(1)
    $sel = Select-ActiveJsonl $seldir
    $selOk = $sel -and ($sel.Name -eq 'newer-stuck.jsonl') -and (Get-StuckInfo $sel.FullName)
    if ($selOk) { Write-Host "  OK selected the content-newest (stuck) session, not the mtime-newest one" -ForegroundColor Green }
    else        { Write-Host ("  FAILED! Picked '{0}' by mtime and missed the stuck session" -f $(if($sel){$sel.Name}else{'<none>'})) -ForegroundColor Red }

    Remove-Item -Recurse -Force -Path $tdir -ErrorAction SilentlyContinue

    Write-Host ''
    Write-Host 'Self-test complete.' -ForegroundColor Cyan
    return
}

# ============================================================================
#  Main loop
# ============================================================================
Write-Host ''
Write-Host '==================================================================' -ForegroundColor Cyan
Write-Host '  Claude Code Rate-Limit Auto-Continue Watchdog started' -ForegroundColor Cyan
Write-Host ('  Poll: {0}s   Safety margin: +{1}min   Resume text: "{2}"' -f $PollSeconds,$SafetyMarginMinutes,$ResumeText) -ForegroundColor Cyan
Write-Host '  Press Ctrl+C to exit' -ForegroundColor DarkGray
Write-Host '==================================================================' -ForegroundColor Cyan

$lastHandledTs = (Get-Date).AddMinutes(-$FreshWindowMinutes)  # Don't act on old limit events from before startup
$state = 'IDLE'   # IDLE -> WAITING -> (resume) -> IDLE

while ($true) {
    try {
        $stuck = @(Get-StuckSessions)

        if ($state -eq 'IDLE') {
            if ($stuck.Count -eq 0) {
                Write-Log "Monitoring... all running claude sessions look normal" 'DarkGray'
            } else {
                # Monthly limit: no reset time available, just alert
                $monthly = @($stuck | Where-Object { $_.IsMonthly -and $_.LimitTs -gt $lastHandledTs })
                foreach ($mm in $monthly) {
                    Write-Log ("[MONTHLY LIMIT] PID {0} ({1}) hit the monthly cap — cannot auto-resume, manual action required" -f $mm.Pid,$mm.Cwd) 'Red'
                    $lastHandledTs = $mm.LimitTs
                }
                # 5-hour rate limit with a known reset time -> auto-resume
                $fresh = @($stuck | Where-Object { -not $_.IsMonthly -and $_.ResetTime -and $_.LimitTs -gt $lastHandledTs })
                if ($fresh.Count -gt 0) {
                    $resetMax = ($fresh | Sort-Object ResetTime -Descending | Select-Object -First 1).ResetTime
                    $script:waitUntil    = $resetMax.AddMinutes($SafetyMarginMinutes)
                    $script:handledUpTo  = ($fresh | Sort-Object LimitTs -Descending | Select-Object -First 1).LimitTs
                    Write-Host ''
                    Write-Log ("Rate limit detected! {0} session(s) affected:" -f $fresh.Count) 'Yellow'
                    foreach ($s in $fresh) { Write-Log ("    PID {0}  {1}  | {2}" -f $s.Pid,$s.Cwd,$s.Text) 'Yellow' }
                    Write-Log ("Reset at {0}, will auto-resume at {1} (+{2}min)" -f `
                        $resetMax.ToString('MM-dd HH:mm'), $script:waitUntil.ToString('MM-dd HH:mm'), $SafetyMarginMinutes) 'Yellow'
                    $state = 'WAITING'
                }
            }
        }
        elseif ($state -eq 'WAITING') {
            $now = Get-Date
            if ($now -ge $script:waitUntil) {
                Write-Host ''
                Write-Log 'Resume time reached, re-checking stuck sessions and injecting continue...' 'Green'
                $nowStuck = @(Get-StuckSessions | Where-Object { -not $_.IsMonthly })
                if ($nowStuck.Count -eq 0) {
                    Write-Log 'No sessions still stuck (may have self-recovered), skipping injection' 'Green'
                } else {
                    foreach ($s in $nowStuck) {
                        $res = Invoke-Resume -TargetPid $s.Pid -Text $ResumeText
                        $ok = $res -like 'OK:*'
                        Write-Log ("    -> PID {0} ({1}) injected '{2}'  [{3}]" -f $s.Pid,$s.Cwd,$ResumeText,$res) ($(if($ok){'Green'}else{'Red'}))
                    }
                }
                $lastHandledTs = $script:handledUpTo
                $state = 'IDLE'
                Write-Host ''
            } else {
                $left = $script:waitUntil - $now
                Write-Log ("Waiting for rate limit to reset... {0:00}:{1:00}:{2:00} remaining  (target {3})" -f `
                    [int]$left.TotalHours,$left.Minutes,$left.Seconds, $script:waitUntil.ToString('HH:mm')) 'Cyan'
            }
        }
    } catch {
        Write-Log ("Loop error: {0}" -f $_.Exception.Message) 'Red'
    }

    Start-Sleep -Seconds $PollSeconds
}
