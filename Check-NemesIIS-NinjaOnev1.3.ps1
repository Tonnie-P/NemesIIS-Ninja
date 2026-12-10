<#
  Check-NemesIIS-NinjaOne.ps1  v1.3  (2026-12-10)
  NemesIIS (CVE-2026-142748) and IIS out-of-band (CVE-2026-105519) host check for NinjaOne. Read-only.

  CUSTOM FIELDS (device scope, type Text; create both once and give automations write access):
    nemesiis      CVE-2026-142748 verdict plus System.Web.dll status,
                  e.g. 'VULNERABLE_UNPATCHED [System.Web VULNERABLE]' or 'NOT_AFFECTED_PLATFORM [System.Web PATCHED]'
    nemesiisIis   CVE-2026-105519 verdict plus OS build status (new in v1.1),
                  e.g. 'PATCHED [OS 20348.6019 PATCHED]'
  To skip a field, set $CustomField or $IisCustomField (near the end of the script) to ''.
  A missing field does not stop the script; it logs a warning instead.

  Run as: SYSTEM, Windows. Use as a scheduled automation, or as a Script Result Condition. No script variables.
  Verdict (CVE-2026-142748) and IisVerdict (CVE-2026-105519) each take one of:
    PATCHED (0)
    NOT_AFFECTED_PLATFORM (0)    Verdict: no IIS, or IIS without ASP.NET. IisVerdict: no IIS (W3SVC absent)
    VULNERABLE_UNPATCHED (1)     alert
    NO_FIX_AVAILABLE_REVIEW (2)  alert: 2012 R2, out-of-support or unknown OS build
    UNKNOWN (3)                  alert: data unreadable
    PATCHED_PENDING_RESTART (4)  warning: reboot or app pool recycle needed, or fix KB installed but not yet running
  Exit code: the worse of the two verdicts (1 > 2 > 3 > 4 > 0).
  A host that runs ASP.NET without IIS (for example ScreenConnect) exits 0 even with an unpatched System.Web.dll,
  because every Windows machine has that DLL. Alert on the field text 'System.Web VULNERABLE' for those hosts.
  A one-line summary and the full JSON result are printed to the activity output.

  The fixed-build tables and KB lists come from MSRC as of 2026-12-10.
  Review them on every .NET Framework and Windows patch cycle.

  CREDITS
    Detection logic: Check-NemesIIS.ps1, https://github.com/offseq/nemesiis-check, MIT License, Copyright (c) 2026 OffSeq.
    NinjaOne port (v1.0): Robert at NinjaOne, shared on the NinjaOne Discord.
    v1.1: David Szpunar.

  CHANGELOG
    v1.3  2026-12-10
      - The summary line flags 'hotfix query FAILED' when Get-HotFix could not be read, so a VULNERABLE result that may
        really be PATCHED_PENDING_RESTART is visible. The build (UBR) decides the verdict, not the hotfix query.
    v1.2  2026-12-10   (withdrawn)
      - Reported UNKNOWN instead of VULNERABLE when the hotfix query failed. Reverted in v1.3: the build is below the
        fix, so the host is exposed whatever the query returns.
    v1.1  2026-12-10
      - Added CVE-2026-105519 (IIS out-of-band update of 2026-12-10): graded from the OS build (UBR), hotpatch-aware,
        reported as IisVerdict and written to the new 'nemesiisIis' field.
      - Both fields now carry the patch status in brackets after the verdict.
      - DotNetStatus (System.Web.dll) and IisOob.Status (OS build) are graded on every host, IIS or not.
      - Windows 11 23H2 (22631) now reports NO_FIX_AVAILABLE_REVIEW and KB5137286 is dropped: MSRC revision 2
        (2026-12-09) removed both from CVE-2026-142748.
      - Exit code is the worse of the two verdicts.
      - Checked Windows 10 1607/1809/21H2/22H2 and Server 2016/2019 rows against MSRC; they were already correct.
    v1.0  December 2026 (MSRC data of 2026-12-08)   Robert at NinjaOne
      - Ported the upstream check to NinjaOne: 'nemesiis' custom field output, one-line summary, exit codes.
      - Detection logic unchanged from upstream.
#>
# 32-bit hosts (e.g. RMM agents) see redirected HKLM\SOFTWARE keys: rerun as 64-bit.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess -and $PSCommandPath) {
    & "$env:WINDIR\sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath
    exit $LASTEXITCODE
}
function Get-FixedBuild([version]$v, [int]$osBuild) {
    # MSRC rows per OS build: .NET 3.5 (CLR2), 4.6.2-4.7.2, 4.8, 4.8.1. No row means no fix (2012 R2, 11 23H2, out-of-support or unknown builds).
    $row = switch ($osBuild) {
        14393 { '2.0.50727.8990', '4.7.4152.0', '4.8.4813.0', '' }
        17763 { '2.0.50727.9077', '4.7.4152.0', '4.8.4813.0', '' }
        { $_ -in 19044, 19045, 20348 } { '2.0.50727.9192', '', '4.8.4813.0', '4.8.9366.0' }
        { $_ -in 26100, 26200, 28000 } { '2.0.50727.9192', '', '', '4.8.9366.0' }
        26300 { '2.0.50727.9192', '', '', '4.8.10011.0' }
    }
    # 4.8 file builds: 4.8 below 9000, 4.8.1 from 9000; 10000+ is the 26H2 servicing line of 4.8.1.
    $i = if ($v.Major -eq 2) { 0 } elseif ($v.Major -eq 4 -and $v.Minor -in 6, 7) { 1 } elseif ($v.Major -eq 4 -and $v.Minor -eq 8) {
        if ($v.Build -lt 9000) { 2 } elseif ($v.Build -lt 10000 -or $osBuild -eq 26300) { 3 } }
    if ($row -and $null -ne $i -and $row[$i]) { $row[$i] } else { $null }
}
function Get-IisOobFix([int]$osBuild, [bool]$isServer) {
    # CVE-2026-105519 fixed UBR per OS build (MSRC affectedProduct, 2026-12-10): full update, then hotpatch (0 = none).
    # 26100 is both Windows 11 24H2 (client line) and Server 2025 (server line, UBR 3xxxx since 2026-01).
    switch ($osBuild) {
        14393 { , @(9784, 0) }
        17763 { , @(9625, 0) }
        { $_ -in 19044, 19045 } { , @(7943, 0) }
        20348 { , @(6019, 0) }
        26100 { if ($isServer) { , @(34034, 33922) } else { , @(10251, 10187) } }
        { $_ -in 26200, 26300 } { , @(10251, 10187) }
        28000 { , @(3782, 0) }
    }
}
function Get-IisOobStatus([int]$osBuild, [int]$ubr, [bool]$isServer, [string[]]$kbs) {
    $fix = Get-IisOobFix $osBuild $isServer
    if (-not $osBuild) { return 'UNKNOWN' }
    if (-not $fix) { return 'NO_MSRC_FIX' }
    if ($ubr -ge $fix[0]) { return 'PATCHED' }
    # Hotpatch UBRs sit below the full-update build of the same month, so only the hotpatch KB proves the hotpatch.
    $hot = if ($isServer) { 'KB5143588' } else { 'KB5143587' }
    if ($fix[1] -and $ubr -ge $fix[1] -and $kbs -contains $hot) { return 'PATCHED' }
    # The build is below the fix, so the host is exposed. A failed hotfix query only blurs VULNERABLE versus
    # PATCHED_PENDING_RESTART (both unprotected); it is flagged in the summary instead.
    if ($kbs | Where-Object { $_ -ne 'QUERY_FAILED' }) { return 'PATCHED_PENDING_RESTART' }
    'VULNERABLE'
}
function Get-FileVersion($vi) { [version]"$($vi.FileMajorPart).$($vi.FileMinorPart).$($vi.FileBuildPart).$($vi.FilePrivatePart)" }

$nt     = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
$build  = [int]$nt.CurrentBuildNumber
$ubr    = [int]$nt.UBR
$isServer = "$($nt.InstallationType)" -like 'Server*'
# Caption only: Win32_OperatingSystem is denied to non-admin network logons.
$os     = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$fixKbs = 'KB5134786', 'KB5137282', 'KB5137284', 'KB5137285', 'KB5137287', 'KB5137288',
          'KB5137289', 'KB5137290', 'KB5137295', 'KB5137297', 'KB5137299', 'KB5138063'
$oobKbs = 'KB5143578', 'KB5143579', 'KB5143580', 'KB5143581', 'KB5143582', 'KB5143583', 'KB5143584', 'KB5143587', 'KB5143588'

$dlls = foreach ($f in Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework*\v*\System.Web.dll",
        "$env:WINDIR\Microsoft.NET\assembly\GAC_*\System.Web\*\System.Web.dll",
        "$env:WINDIR\assembly\GAC_*\System.Web\*\System.Web.dll" -ErrorAction SilentlyContinue) {
    $v   = Get-FileVersion $f.VersionInfo
    $min = Get-FixedBuild $v $build
    [pscustomobject]@{ Path = $f.FullName; Version = "$v"; FixedIn = $min
        Status = if (-not $min) { 'NO_MSRC_FIX' } elseif ($v -ge [version]$min) { 'PATCHED' } else { 'VULNERABLE' } }
}

# Service key, not Get-Service: the SCM hides services from non-admin network logons.
$w3svc = Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\W3SVC'
$svc   = Get-Service W3SVC -ErrorAction SilentlyContinue
$iis   = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction SilentlyContinue
$comp  = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp\Components' -ErrorAction SilentlyContinue
# Registry instead of Get-WindowsFeature: same on client and server SKUs, no module needed.
$aspnet = @('ASPNET45', 'ASPNET', 'NetFxExtensibility45', 'NetFxExtensibility' | Where-Object { $comp.$_ -eq 1 })

$sites = @(); $sitesError = $null; $handlers = $null
if ($w3svc) {
    try {
        Add-Type -Path "$env:WINDIR\System32\inetsrv\Microsoft.Web.Administration.dll"
        $sm = New-Object Microsoft.Web.Administration.ServerManager
        # Throws if applicationHost.config is unreadable; ServerManager.Sites would just be empty.
        $hs = $sm.GetApplicationHostConfiguration().GetSection('system.webServer/handlers').GetCollection()
        # Catches aspnet_regiis registrations that leave no InetStp\Components entry.
        $handlers = @($hs | Where-Object { $_['type'] -like 'System.Web.UI.PageHandlerFactory*' -or $_['scriptProcessor'] -like '*aspnet_isapi.dll' }).Count
        $sites = @(foreach ($s in $sm.Sites) {
            $apps = @(foreach ($a in $s.Applications) {
                $pool = $sm.ApplicationPools[$a.ApplicationPoolName]
                $clr  = if ($pool) { $pool.ManagedRuntimeVersion } else { 'MISSING_POOL' }
                $bits = if ($pool.Enable32BitAppOnWin64 -or -not [Environment]::Is64BitOperatingSystem) { 32 } else { 64 }
                $gac  = if ($clr -eq 'v2.0') { "$env:WINDIR\assembly\GAC_$bits\" } else { "$env:WINDIR\Microsoft.NET\assembly\GAC_$bits\" }
                $sw   = ($dlls | Where-Object { $_.Path.StartsWith($gac, 'OrdinalIgnoreCase') }).Status -join ','
                $path = [Environment]::ExpandEnvironmentVariables("$($a.VirtualDirectories['/'].PhysicalPath)")
                $tf   = try { $sm.GetWebConfiguration($s.Name, $a.Path).GetSection('system.web/httpRuntime')['targetFramework'] } catch { 'CONFIG_ERROR' }
                $pre  = try { ([xml](Get-Content -LiteralPath (Join-Path $path 'PrecompiledApp.config') -Raw -ErrorAction Stop)).precompiledApp.updatable } catch { $null }
                [pscustomobject]@{ Path = $a.Path; PhysicalPath = $path; AppPool = $a.ApplicationPoolName
                    Clr = $clr; Bitness = $bits; Pipeline = "$($pool.ManagedPipelineMode)"
                    SystemWebStatus = if ($clr -notmatch '^v[24]') { $null } elseif ($sw) { $sw } else { 'DLL_NOT_FOUND' }
                    # Akamai: targetFramework >= 4.6.2 disables the legacy path handling (defence in depth, not a fix)
                    HttpRuntimeTargetFramework = $tf; PrecompiledUpdatable = $pre }
            })
            $state = try { "$($s.State)" } catch { 'Unknown' }
            [pscustomobject]@{ Name = $s.Name; State = $state; Applications = $apps
                Bindings = ($s.Bindings | ForEach-Object { "$($_.Protocol)/$($_.BindingInformation)" }) -join ';' }
        })
    } catch { $sitesError = $_.Exception.Message }
}

$reboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
          (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
# A flag, not $null: an empty @() returned from try { } unrolls to $null and would read as a failed query.
$hotfixOk = $true
$hotfixes = try { @(Get-HotFix -ErrorAction Stop | ForEach-Object HotFixID) } catch { $hotfixOk = $false }
$kbs    = if (-not $hotfixOk) { @('QUERY_FAILED') } else { @($hotfixes | Where-Object { $_ -in $fixKbs }) }
$oobKb  = if (-not $hotfixOk) { @('QUERY_FAILED') } else { @($hotfixes | Where-Object { $_ -in $oobKbs }) }
# Old System.Web stays mapped in running workers until recycle.
$loaded = @(Get-Process w3wp -ErrorAction SilentlyContinue | ForEach-Object {
    $p = $_
    try {
        $files = @($p.Modules | ForEach-Object FileName)
        # Windows PowerShell lists only modules of its own bitness: ask one matching the worker.
        if ([Environment]::Is64BitOperatingSystem -and ($p.Path -like '*\SysWOW64\*') -eq [Environment]::Is64BitProcess -and -not ($files -match '\\System\.Web(\.ni)?\.dll$')) {
            $files = @(& "$env:WINDIR\$(if ([Environment]::Is64BitProcess) { 'SysWOW64' } else { 'sysnative' })\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "(Get-Process -Id $($p.Id) -ErrorAction Stop).Modules.FileName")
        }
        # Without access the module list is empty rather than an error.
        if (-not $files) { throw }
        $files -match '\\System\.Web(\.ni)?\.dll$' | ForEach-Object { [pscustomobject]@{ Pid = $p.Id; Path = $_; Version = "$(Get-FileVersion (Get-Item -LiteralPath $_).VersionInfo)" } }
    } catch { [pscustomobject]@{ Pid = $p.Id; Path = $null; Version = 'UNREADABLE' } }
})
$stale = @($loaded | Where-Object { $_.Version -ne 'UNREADABLE' -and [version]$_.Version -lt ((Get-FixedBuild ([version]$_.Version) $build) -as [version]) }).Count -gt 0
$inUse = if ($sitesError) { $null } else { @($sites | Where-Object State -eq 'Started' | ForEach-Object Applications | Where-Object Clr -match '^v[24]').Count -gt 0 }

# Graded on every host, IIS or not.
$dotNetStatus = if (-not $dlls) { 'NOT_FOUND' } elseif ($dlls.Status -contains 'VULNERABLE') { 'VULNERABLE' }
    elseif ($dlls.Status -contains 'NO_MSRC_FIX') { 'NO_MSRC_FIX' } else { 'PATCHED' }
$oobFix    = Get-IisOobFix $build $isServer
$oobStatus = Get-IisOobStatus $build $ubr $isServer $oobKb

$verdict = if (-not $w3svc) { 'NOT_AFFECTED_PLATFORM' }
    elseif (-not $build) { 'UNKNOWN' }
    elseif (-not $aspnet -and -not $handlers) { if ($comp -and $null -ne $handlers) { 'NOT_AFFECTED_PLATFORM' } else { 'UNKNOWN' } }
    elseif (-not $dlls) { 'UNKNOWN' }
    elseif ($dlls.Status -contains 'VULNERABLE') { 'VULNERABLE_UNPATCHED' }
    elseif ($dlls.Status -contains 'NO_MSRC_FIX') { 'NO_FIX_AVAILABLE_REVIEW' }
    elseif ($reboot -or $stale) { 'PATCHED_PENDING_RESTART' }
    elseif ($loaded.Version -contains 'UNREADABLE') { 'UNKNOWN' }
    else { 'PATCHED' }

$iisVerdict = if (-not $w3svc) { 'NOT_AFFECTED_PLATFORM' }
    elseif ($oobStatus -eq 'UNKNOWN') { 'UNKNOWN' }
    elseif ($oobStatus -eq 'VULNERABLE') { 'VULNERABLE_UNPATCHED' }
    elseif ($oobStatus -eq 'NO_MSRC_FIX') { 'NO_FIX_AVAILABLE_REVIEW' }
    elseif ($oobStatus -eq 'PATCHED_PENDING_RESTART') { 'PATCHED_PENDING_RESTART' }
    else { 'PATCHED' }

$exitMap = @{ PATCHED = 0; NOT_AFFECTED_PLATFORM = 0; VULNERABLE_UNPATCHED = 1; NO_FIX_AVAILABLE_REVIEW = 2; UNKNOWN = 3; PATCHED_PENDING_RESTART = 4 }
$rank    = @{ 1 = 4; 2 = 3; 3 = 2; 4 = 1; 0 = 0 }
$codes   = @($exitMap[$verdict], $exitMap[$iisVerdict])
$exit    = if ($rank[$codes[0]] -ge $rank[$codes[1]]) { $codes[0] } else { $codes[1] }
$summary = "NemesIIS(142748)=$verdict [System.Web $dotNetStatus]; IIS(105519)=$iisVerdict [OS $build.$ubr $oobStatus]" +
    $(if (-not $hotfixOk) { '; hotfix query FAILED (VULNERABLE may be PATCHED_PENDING_RESTART)' } else { '' })

$result = [pscustomobject]@{
    TimestampUtc     = (Get-Date).ToUniversalTime().ToString('o')
    Host             = $env:COMPUTERNAME
    OS               = "$(if ($os) { $os.Caption } else { $nt.ProductName }) build $build.$ubr"
    PSVersion        = "$($PSVersionTable.PSVersion)"
    Elevated         = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    IISVersion       = if ($iis) { "$($iis.MajorVersion).$($iis.MinorVersion)" } else { $null }
    W3SVC            = if (-not $w3svc) { $null } elseif ($svc) { "$($svc.Status)" } else { 'UNREADABLE' }
    AspNetComponents = $aspnet -join ','
    AspNetHandlers   = $handlers
    AspNetInUse      = $inUse
    LoadedSystemWeb  = $loaded
    SystemWeb        = @($dlls)
    DotNetStatus     = $dotNetStatus
    RebootPending    = $reboot
    InstalledFixKBs  = $kbs -join ','
    IisOob           = [pscustomobject]@{ FixedIn = if ($oobFix) { "$build.$($oobFix[0])" } else { $null }
                           HotpatchFixedIn = if ($oobFix -and $oobFix[1]) { "$build.$($oobFix[1])" } else { $null }
                           Status = $oobStatus; InstalledKBs = $oobKb -join ',' }
    Sites            = $sites
    SitesError       = $sitesError
    Verdict          = $verdict
    IisVerdict       = $iisVerdict
    Summary          = $summary
}

# ---------------------------------------------------------------------------
# NinjaOne output
# ---------------------------------------------------------------------------
$CustomField    = 'nemesiis'      # device custom field (Text): NemesIIS verdict
$IisCustomField = 'nemesiisIis'   # device custom field (Text): CVE-2026-105519 verdict; '' to skip
function Set-Field($Name, $Value, $Type) {
    if (-not $Name) { return }
    try { Set-NinjaProperty -Name $Name -Value $Value -Type $Type -ErrorAction Stop }
    catch { Write-Warning "Could not write custom field '$Name': $($_.Exception.Message)" }
}

Write-Output "$summary | $($result.OS) | .NET KBs: $(if ($result.InstalledFixKBs) { $result.InstalledFixKBs } else { 'none' }) | OOB KBs: $(if ($result.IisOob.InstalledKBs) { $result.IisOob.InstalledKBs } else { 'none' }) | RebootPending: $($result.RebootPending)"

# Verdict first so conditions can match on it; the bracket carries the patch state even when the verdict is
# NOT_AFFECTED_PLATFORM (e.g. ScreenConnect, which loads System.Web without IIS).
Set-Field $CustomField "$($result.Verdict) [System.Web $dotNetStatus]" 'Text'
Set-Field $IisCustomField "$($result.IisVerdict) [OS $build.$ubr $oobStatus]" 'Text'

$result | ConvertTo-Json -Depth 5

exit [int]$exit