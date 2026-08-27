# Windows-side orchestrator: runs scripts/setup.sh inside WSL (waiting for
# it to actually finish, not just detaching), then starts heip-server in
# WSL, waits until it's actually listening, then builds heip-gui natively
# on Windows (WebView2, no OpenFHE needed) so it can reach the WSL-hosted
# server over http://localhost:8787 — the split heip-gui's own doc
# comments describe as the intended way to run this app. Does NOT launch
# heip-gui itself - that's the installer's Finished-page [Run] entry's
# job, once this has built it.
#
# Launched by installer/Axion-Setup.iss's CurStepChanged(ssPostInstall)
# hidden in the background (Exec ..., ewNoWait), while the standard
# Installing page polls %TEMP%\axion-launch.log for status text and
# %TEMP%\axion-launch.done for the exit code. Log everything to that file;
# no popups here - the installer surfaces failure, not this script.
#
# Meant to be invoked by installer/Axion-Setup.iss, but safe to run
# directly: powershell -ExecutionPolicy Bypass -File scripts/launch.ps1
param(
    [switch]$SkipGui,
    [switch]$SkipOpenfhe,
    [switch]$SkipBuild,
    [switch]$SkipLaunch
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path "$PSScriptRoot\..").Path
$LogFile = Join-Path $env:TEMP "axion-launch.log"
$DoneMarker = Join-Path $env:TEMP "axion-launch.done"
Remove-Item $DoneMarker -ErrorAction SilentlyContinue

function Write-Log($msg) {
    Add-Content -Path $LogFile -Value "[$(Get-Date -Format 'HH:mm:ss')] $msg"
}

# Appends a captured output file to the log, if it actually has anything.
function Add-CapturedOutput([string]$Path) {
    $text = Get-Content $Path -Raw -ErrorAction SilentlyContinue
    if ($text) {
        Add-Content -Path $LogFile -Value $text
    }
}

function Convert-ToWslPath([string]$WinPath) {
    $drive = $WinPath.Substring(0, 1).ToLower()
    $rest = $WinPath.Substring(2) -replace '\\', '/'
    return "/mnt/$drive$rest"
}

function Test-PortOpen([string]$HostName, [int]$Port) {
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $task = $client.ConnectAsync($HostName, $Port)
        $completed = $task.Wait(1000)
        $open = $completed -and $client.Connected
        $client.Close()
        return $open
    } catch {
        return $false
    }
}

# Runs wsl.exe hidden, with stdout/stderr redirected straight to disk (not
# a pipe someone has to actively drain — a chatty child like `cargo build`
# can otherwise fill an undrained pipe buffer and deadlock).
function Invoke-WslHidden([string]$BashCmd, [switch]$Wait) {
    $stdout = [System.IO.Path]::GetTempFileName()
    $stderr = [System.IO.Path]::GetTempFileName()
    # Start-Process -ArgumentList takes the CreateProcess path (not
    # ShellExecute) as soon as -WindowStyle/-RedirectStandard* are used,
    # and that path does NOT quote array elements containing spaces the
    # way the plain ShellExecute path does - confirmed by testing: without
    # this explicit quoting, wsl.exe receives the command string split on
    # whitespace into unrelated positional args instead of one argument
    # (e.g. `bash -lc "sleep 5"` arrived as bash -c "sleep" with "5" as
    # $0, producing "sleep: missing operand").
    $quotedCmd = '"' + $BashCmd + '"'
    $params = @{
        FilePath               = "wsl.exe"
        ArgumentList            = @('-e', 'bash', '-lc', $quotedCmd)
        WindowStyle             = "Hidden"
        PassThru                = $true
        RedirectStandardOutput  = $stdout
        RedirectStandardError   = $stderr
    }
    $proc = Start-Process @params
    if ($Wait) {
        # Wait-Process, not Start-Process -Wait: -Wait puts the process in
        # a Windows job object and waits for every descendant to exit too,
        # not just wsl.exe itself. Wait-Process waits only on wsl.exe.
        $proc | Wait-Process
        Add-CapturedOutput $stdout
        Add-CapturedOutput $stderr
        Remove-Item $stdout, $stderr -ErrorAction SilentlyContinue
        return $proc.ExitCode
    }
    Write-Log "heip-server output redirected to $stdout / $stderr"
    return $null
}

# Reads whatever bytes were appended to $Path since the last call (tracked
# via $SeenBytes, passed by ref) and returns just the new text, or $null if
# nothing new. Opened with FileShare.ReadWrite so this can tail a file the
# redirected child process still has open for writing - a plain
# Get-Content -Wait works for that, but re-reading from offset 0 every tick
# does not scale once the OpenFHE build log reaches multiple MB.
function Read-NewBytes([string]$Path, [ref]$SeenBytes) {
    $len = (Get-Item $Path -ErrorAction SilentlyContinue).Length
    if (-not $len -or $len -le $SeenBytes.Value) { return $null }
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $stream.Seek($SeenBytes.Value, [System.IO.SeekOrigin]::Begin) | Out-Null
        $buf = New-Object byte[] ($len - $SeenBytes.Value)
        $stream.Read($buf, 0, $buf.Length) | Out-Null
    } finally {
        $stream.Close()
    }
    $SeenBytes.Value = $len
    return [System.Text.Encoding]::UTF8.GetString($buf)
}

# Like Invoke-WslHidden -Wait, but tails stdout/stderr into $LogFile live as
# the child runs instead of dumping everything in one shot once it exits.
# scripts/setup.sh alone can run 10-20 minutes (building OpenFHE) with
# nothing else happening in between - without this, installer/Axion-
# Setup.iss's "last log line" status text (and its step checklist) would
# sit frozen for that entire span even though real progress is happening,
# indistinguishable from a hang. `stdbuf -oL -eL` on the invoked bash makes
# its own say()/info()/ok() lines (printf, in setup.sh) flush per-line
# instead of glibc's default full-buffering when stdout isn't a tty;
# scripts/setup.sh separately wraps its own long-running cmake/make calls
# the same way, for the same reason.
function Invoke-WslTailed([string]$BashCmd) {
    $stdout = [System.IO.Path]::GetTempFileName()
    $stderr = [System.IO.Path]::GetTempFileName()
    $quotedCmd = '"' + $BashCmd + '"'
    $params = @{
        FilePath               = "wsl.exe"
        ArgumentList            = @('-e', 'stdbuf', '-oL', '-eL', 'bash', '-lc', $quotedCmd)
        WindowStyle             = "Hidden"
        PassThru                = $true
        RedirectStandardOutput  = $stdout
        RedirectStandardError   = $stderr
    }
    $proc = Start-Process @params
    $seenOut = 0
    $seenErr = 0
    while (-not $proc.HasExited) {
        Start-Sleep -Milliseconds 400
        $new = Read-NewBytes $stdout ([ref]$seenOut)
        if ($new) { Add-Content -Path $LogFile -Value $new -NoNewline }
        $new = Read-NewBytes $stderr ([ref]$seenErr)
        if ($new) { Add-Content -Path $LogFile -Value $new -NoNewline }
    }
    # Final drain: the loop's last tail happened up to 400ms before exit,
    # so a bit of trailing output is still only on disk, not yet copied in.
    Start-Sleep -Milliseconds 200
    $new = Read-NewBytes $stdout ([ref]$seenOut)
    if ($new) { Add-Content -Path $LogFile -Value $new -NoNewline }
    $new = Read-NewBytes $stderr ([ref]$seenErr)
    if ($new) { Add-Content -Path $LogFile -Value $new -NoNewline }
    Remove-Item $stdout, $stderr -ErrorAction SilentlyContinue
    return $proc.ExitCode
}

# Runs the whole flow and returns an exit code - every early-out is a
# plain `return`, so the marker file always gets written exactly once, at
# the bottom of the script, regardless of which path was taken.
function Invoke-Main {
    Write-Log "=== launch.ps1 starting (SkipGui=$SkipGui SkipOpenfhe=$SkipOpenfhe SkipBuild=$SkipBuild SkipLaunch=$SkipLaunch) ==="
    $wslRepo = Convert-ToWslPath $RepoRoot

    Write-Log "Running scripts/setup.sh inside WSL"
    $setupFlags = @('--yes')
    if ($SkipGui)     { $setupFlags += '--no-gui' }
    if ($SkipOpenfhe) { $setupFlags += '--no-openfhe' }
    if ($SkipBuild)   { $setupFlags += '--no-build' }
    $setupCmd = "cd '$wslRepo' && chmod +x scripts/setup.sh && ./scripts/setup.sh $($setupFlags -join ' ')"

    $exitCode = Invoke-WslTailed -BashCmd $setupCmd
    if ($exitCode -ne 0) {
        Write-Log "FAILED: scripts/setup.sh exited $exitCode. If something needed sudo and this is the first run on this machine, it can't prompt for a password here - run scripts\setup.sh yourself once from a WSL terminal, then re-run this."
        return $exitCode
    }
    Write-Log "WSL setup finished"

    if ($SkipLaunch) {
        Write-Log "Skipping heip-server/heip-gui (-SkipLaunch)"
        return 0
    }

    if (Test-PortOpen "localhost" 8787) {
        Write-Log "heip-server already running (something is listening on localhost:8787)"
    } else {
        Write-Log "Starting heip-server in WSL"
        Invoke-WslHidden -BashCmd "cd '$wslRepo' && cargo run -p heip-server --bin heip-server" | Out-Null

        # cargo run -p heip-server here can rebuild a chunk of shared deps
        # even right after `cargo build --workspace`: resolver v2 unifies
        # feature flags across the whole workspace for that build, but a
        # single -p build only unifies within heip-server's own subgraph,
        # so a handful of crates get a differently-flagged (and thus
        # uncached) rebuild the first time. Budget for that, not just a
        # cold start.
        Write-Log "Waiting for heip-server on http://localhost:8787 (first run may need to rebuild some deps)"
        $ready = $false
        for ($i = 0; $i -lt 480; $i++) {
            if (Test-PortOpen "localhost" 8787) { $ready = $true; break }
            Start-Sleep -Seconds 1
        }
        if ($ready) {
            Write-Log "heip-server is listening"
        } else {
            Write-Log "FAILED: heip-server did not come up within 480s. It's still running in the background inside WSL (not killed) - check its output file noted above, or run 'wsl.exe' and 'ps aux | grep heip-server' yourself."
            return 1
        }
    }

    Write-Log "Building heip-gui natively (Windows/MSVC, no WSL needed)"
    # .cargo/config.toml pins target-dir to a Unix path ("/home/.../axion-
    # cargo-target") so WSL keeps build artifacts off the slow /mnt/c mount
    # - see that file's own comment. Windows-native cargo reads the same
    # repo config and, having no drive letter to anchor to, resolves that
    # leading "/" against the current drive (e.g. C:\home\...), silently
    # redirecting this build away from the repo's own target\ directory.
    # Force it back explicitly so the exe ends up where this script
    # expects it.
    $env:CARGO_TARGET_DIR = Join-Path $RepoRoot "target"
    # Run via Start-Process (file-redirected), not `& cargo ... 2>&1`:
    # cargo writes its normal build progress to stderr by design, and
    # PowerShell turns redirected native-command stderr into error records
    # - fatal ones, under $ErrorActionPreference = "Stop" - so `2>&1` here
    # would abort the script on cargo's first ordinary "Compiling ..."
    # line, not an actual failure. Confirmed by hitting exactly that while
    # testing this script.
    $buildStdout = [System.IO.Path]::GetTempFileName()
    $buildStderr = [System.IO.Path]::GetTempFileName()
    # -Wait (not used here) puts the process in a Windows job object and
    # waits for every descendant to exit, not just cargo itself. MSVC's
    # linker spawns mspdbsrv.exe, which deliberately lingers in the
    # background for several minutes ("hot" startup, to speed up
    # subsequent links) - with -Wait, that alone stalled this step for
    # ~15 minutes after the actual build (31s) had already finished.
    # Wait-Process waits only on the process we actually started.
    $buildProc = Start-Process -FilePath "cargo" -ArgumentList @('build', '-p', 'heip-gui', '--bin', 'heip-gui') `
        -WorkingDirectory $RepoRoot -NoNewWindow -PassThru `
        -RedirectStandardOutput $buildStdout -RedirectStandardError $buildStderr
    $buildProc | Wait-Process
    Add-CapturedOutput $buildStdout
    Add-CapturedOutput $buildStderr
    if ($buildProc.ExitCode -ne 0) {
        Write-Log "FAILED: heip-gui build exited $($buildProc.ExitCode)"
        return $buildProc.ExitCode
    }
    Write-Log "heip-gui built"
    return 0
}

$code = Invoke-Main
Set-Content -Path $DoneMarker -Value $code
exit $code
