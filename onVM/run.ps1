[CmdletBinding()]
param(
    [Parameter(Position = 0, Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$SampleExe,

    [string]$OutputDir = (Join-Path $PSScriptRoot 'traces'),

    [ValidateRange(0, 2147483)]
    [int]$TimeoutSeconds = 180
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$RansackRoot = Split-Path -Parent $PSScriptRoot
$PinPath = Join-Path $RansackRoot 'pin\pin.exe'
$RulesDir = Join-Path $RansackRoot 'assets'
$ToolDll64 = Join-Path $PSScriptRoot 'ransomflow\Build\ransomflow_x64.dll'
$ToolDll32 = Join-Path $PSScriptRoot 'ransomflow\Build\ransomflow.dll'

# Repeated blocks have a separate four-entry threshold in the collector.
$LoopTriggerIters = 4
$KeySnapshotBytes = 4096
$TraceSystemImages = 0
$FollowChildren = 0
$FollowMemcpy = 1

function Get-PeBitness {
    param([string]$Path)
    try {
        $fs = [System.IO.File]::OpenRead($Path)
        try {
            $br = New-Object System.IO.BinaryReader -ArgumentList @($fs)

            $fs.Position = 0x3C
            $peOff = $br.ReadInt32()
            if ($peOff -le 0 -or $peOff -gt 0x1000) { return 64 }

            # Only an i386 image needs the CLR check for AnyCPU.
            $fs.Position = $peOff + 4
            if ($br.ReadUInt16() -ne 0x014c) { return 64 }
            $numSections = $br.ReadUInt16()
            $fs.Position = $peOff + 20
            $sizeOptHeader = $br.ReadUInt16()

            $optBase = $peOff + 24
            $fs.Position = $optBase
            $optMagic = $br.ReadUInt16()
            $ddOffset = if ($optMagic -eq 0x020B) { 112 } else { 96 }

            # Read the full CLR directory entry so truncated entries still fail.
            $fs.Position = $optBase + $ddOffset + 14 * 8
            $clrRva = $br.ReadUInt32()
            $null = $br.ReadUInt32()
            if ($clrRva -eq 0) { return 32 }

            # Map the CLR header RVA to its file offset.
            $sectionTable = $optBase + $sizeOptHeader
            $clrFileOff = 0
            for ($i = 0; $i -lt $numSections; $i++) {
                $secStart = $sectionTable + $i * 40
                $fs.Position = $secStart + 8
                $vSize = $br.ReadUInt32()
                $vAddr = $br.ReadUInt32()
                $rSize = $br.ReadUInt32()
                $rOff  = $br.ReadUInt32()
                $vEnd  = $vAddr + [Math]::Max($vSize, $rSize)
                if ($clrRva -ge $vAddr -and $clrRva -lt $vEnd) {
                    $clrFileOff = $rOff + ($clrRva - $vAddr)
                    break
                }
            }
            if ($clrFileOff -eq 0) { return 32 }

            # IMAGE_COR20_HEADER.Flags
            $fs.Position = $clrFileOff + 0x10
            $corFlags = $br.ReadUInt32()

            $is32Required  = ($corFlags -band 0x00000002) -ne 0
            $is32Preferred = ($corFlags -band 0x00020000) -ne 0
            if ($is32Required -or $is32Preferred) { return 32 }
            return 64
        }
        finally {
            $fs.Close()
        }
    }
    catch {
        return 64
    }
}

function Invoke-PinAttempt {
    param(
        [Parameter(Mandatory)] [string]$ToolDllPath,
        [Parameter(Mandatory)] [int]$Bits,
        [Parameter(Mandatory)] [string]$SamplePath,
        [Parameter(Mandatory)] [string]$OutDir,
        [Parameter(Mandatory)] [int]$TimeoutSeconds
    )

    $pinArgs = @()
    if ($FollowChildren -eq 1) { $pinArgs += @("-follow_execv", "1") }
    $pinArgs += @(
        "-t", $ToolDllPath,
        "-out_dir", $OutDir,
        "-rules_dir", $RulesDir,
        "-loop_trigger_iters", "$LoopTriggerIters",
        "-key_snapshot_bytes", "$KeySnapshotBytes",
        "-trace_system_images", "$TraceSystemImages",
        "-follow_children", "$FollowChildren",
        "-follow_memcpy", "$FollowMemcpy"
    )
    $pinArgs += @("--", $SamplePath)

    $pinStdout = Join-Path $OutDir ("pin_stdout_{0}bit.log" -f $Bits)
    $pinStderr = Join-Path $OutDir ("pin_stderr_{0}bit.log" -f $Bits)

    Write-Host ("[*] launching Pin ({0}-bit DLL): {1}" -f $Bits, $ToolDllPath)
    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = $PinPath
    $start.WorkingDirectory = $OutDir
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.Arguments = (($pinArgs | ForEach-Object { '"' + $_ + '"' }) -join ' ')
    $proc = $null
    $stdoutFile = $null
    $stderrFile = $null
    try {
        $stdoutFile = [System.IO.File]::Create($pinStdout)
        $stderrFile = [System.IO.File]::Create($pinStderr)
        $proc = [System.Diagnostics.Process]::Start($start)
        $stdoutCopy = $proc.StandardOutput.BaseStream.CopyToAsync($stdoutFile)
        $stderrCopy = $proc.StandardError.BaseStream.CopyToAsync($stderrFile)
        if ($TimeoutSeconds -eq 0) { $proc.WaitForExit() }
        elseif (-not $proc.WaitForExit($TimeoutSeconds * 1000)) {
            $proc.Kill()
            throw 'Pin timeout'
        }
        if (-not ($stdoutCopy.Wait(10000) -and $stderrCopy.Wait(10000))) {
            throw 'Incomplete output'
        }
        return $proc.ExitCode
    } finally {
        if ($stdoutFile) { $stdoutFile.Dispose() }
        if ($stderrFile) { $stderrFile.Dispose() }
        if ($proc) { $proc.Dispose() }
    }
}

if (-not (Test-Path -LiteralPath $SampleExe -PathType Leaf)) {
    throw "Input not found at $SampleExe"
}
$inputPath = (Resolve-Path -LiteralPath $SampleExe).Path
$bits = Get-PeBitness -Path $inputPath
$tool = if ($bits -eq 32) { $ToolDll32 } else { $ToolDll64 }
foreach ($file in @($PinPath, $tool, "$RulesDir\crypto_api.json", "$RulesDir\io_activity.json", "$RulesDir\dll_roles.json")) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing capture component $file" }
}

$stem = [IO.Path]::GetFileNameWithoutExtension($inputPath)
$tracePath = Join-Path $OutputDir ("trace_" + $stem)
if (Test-Path -LiteralPath $tracePath) {
    throw "Trace already exists at $tracePath. Select a new -OutputDir."
}
$trace = (New-Item -Path $tracePath -ItemType Directory).FullName
$code = Invoke-PinAttempt -ToolDllPath $tool -Bits $bits -SamplePath $inputPath -OutDir $trace `
    -TimeoutSeconds $TimeoutSeconds
if ($code -ne 0) { throw "Pin exited with code $code. Check logs in $trace" }
$done = Get-Content -LiteralPath (Join-Path $trace 'ransomflow_done.json') -Raw | ConvertFrom-Json
$marker = Join-Path $trace ("proc_{0}\ransomflow_done.json" -f [int]$done.pid)
$processDone = Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json
if ($done.pid -le 0 -or $processDone.pid -ne $done.pid -or
    $processDone.end_tick_ms -ne $done.end_tick_ms -or
    $processDone.image -ne $done.image -or $done.io_summary_final -ne $true) {
    throw "Inconsistent completion records in $trace"
}
Write-Host "Capture complete in $trace"
