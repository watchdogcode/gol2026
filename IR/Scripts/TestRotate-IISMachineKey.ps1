<#
.SYNOPSIS
    Verifies Windows/.NET prerequisites and optionally rotates IIS machine keys locally or from a server CSV.
.DESCRIPTION
    Selects a validation profile from the Windows build and the installed .NET Framework Release:
      Server 2016: Windows 14393.9784+, .NET 4.6.2-4.8, .NET 2.0 MSRC 2.0.50727.8990/VEX 2.0.50727.9077.
      Server 2019: Windows 17763.9623+, .NET 4.7.2-4.8, .NET 2.0 floor 2.0.50727.9077.
      Server 2022: Windows 20348.6016+, .NET 4.8-4.8.1, .NET 2.0 floor 2.0.50727.9192.
      Server 2025: Windows 26100.34029+, .NET 4.8.1, .NET 2.0 floor 2.0.50727.9192.
    Server 2025 also accepts installed hotpatch KB5134633, KB5143439 or KB5143588.
    Server 2016 uses a historical Windows baseline, not an IIS2Bleed patch requirement.
    All profiles require NET-Framework-Core installed, both 32-/64-bit System.Web.dll copies of each
    runtime to pass, and no pending CBS/Windows Update reboot or file rename.
    NET Framework 4.x DLL floors depend on the Release: 4.7.4152.0 for 4.6.2-4.7.2, 4.8.4813.0 for 4.8,
    and 4.8.9366.0 for 4.8.1. Unsupported OS/runtime combinations are blocked, even with Force.
    MSRCMet and VEXMet are required baseline comparisons, not independent scanner certifications.
    Package inventory is informational; it does not replace the build and DLL checks.
    Any failed check returns BLOCKED without changing configurations, deleting keys or restarting IIS.
    Missing/unreadable prerequisites return ERROR. Verification runs again before confirmed rotation.

    Local environment variables (explicit command-line options take precedence):
      Apply = false   report only, without prompting.
      Apply = true    verify and, if every requirement passes, rotate after the safety confirmation.
      Apply unset     ask in an interactive console; report only in remoting/non-interactive execution.
      KeyMode         Remove (default) or Replace. Invalid values return ERROR.
      Force = true    repeat a previously recorded rotation; never bypass verification.
      ResultUDF       1..30 writes the result to a Datto UDF, including report-only/blocked results.
                      Leave unset to avoid this optional registry write.

    CSV mode:
      Provide -CsvPath pointing to a local comma-separated CSV with a ComputerName header, for example:
        ComputerName
        srv-iis2016.contoso.local
        srv-iis2019.contoso.local
      Hostnames, FQDNs and IPv4 addresses are accepted. Blank/invalid rows reject the entire CSV before
      contacting servers; duplicate names are processed once, case-insensitively. No passwords belong in CSV.
      Targets are processed sequentially using the Microsoft.PowerShell WinRM endpoint. This file's content
      is sent to each target; it need not be copied there. CSV mode never falls back to local rotation.
      Without -Apply it reports only, regardless of local or remote Apply environment variables.
      With -Apply it asks once before processing the batch; -Confirm:$false explicitly suppresses this prompt.
      -WhatIf with -Apply performs no remote work. Optional -Credential supplies an in-memory PSCredential;
      otherwise the current account is used. -UseSSL selects HTTPS. -OutputCsv exports a summary.
      Each target emits a structured result with its OS profile, checks, status, detail and backup location.
      Connection/execution failures produce ERROR and processing continues; there are no automatic retries.
      A lost connection can leave an uncertain remote outcome: inspect the target before rerunning.
      Sessions are closed after each target. Batch results do not write Datto UDFs.

    Run as administrator or SYSTEM using Windows PowerShell 5.1; prefer a 64-bit host.
    Remote targets need WinRM enabled, firewall access and an administrative account allowed by the endpoint.
    Prefer domain/Kerberos or properly configured HTTPS; do not disable TLS checks or use wildcard TrustedHosts.
    SharePoint is excluded. Use a maintenance window, protected backups and a tested recovery plan.
    Remove uses auto-generated keys and is unsuitable for applications requiring fixed/shared keys.
    Replace does not synchronize a web farm. Rotation interrupts IIS and invalidates sessions/ViewState.
    Data encrypted with old keys may become unreadable. Obtain application-owner approval first.

    Known operational limitations: no automatic rollback, no backup of deleted
    auto-generated registry keys, and no complete resolution of machine.config, configSource or effective
    inherited keys. Configurations are saved before IIS stops, so failures may leave partial changes.
    Encrypted/unreadable inventory entries and unresolved pool accounts block this script.
    Backup ACL command success is checked, but operators must still verify permissions and recovery.
    DONE means no reported rotation error, not that every effective key or application was validated.

    Exit codes: DONE/ALREADY_DONE 0, FAILED 1, BLOCKED 2, OUT_OF_SCOPE 3, ERROR 4, REPORT_ONLY 6.
.EXAMPLE
    $env:Apply = 'false'
    $env:Force = 'false'
    $env:ResultUDF = ''
    & 'C:\Scripts\TestRotate.ps1'

    Verify and inventory without rotating.
    A Server 2016 .NET 2.0 version of 2.0.50727.8990 is BLOCKED by the selected VEX floor.
.EXAMPLE
    $env:Apply = 'true'
    $env:Force = 'false'
    $env:ResultUDF = ''
    $env:KeyMode = 'Remove'
    & 'C:\Scripts\TestRotate.ps1'

    After application-owner approval, verify and rotate only if all checks pass.
    The safety confirmation can be explicitly suppressed with -Confirm:$false.
.NOTES
    Version 1.1, 2026-12-30. OS/runtime-specific strict verification and sequential CSV remoting.
    Baselines are dated minimums, not proof of current patch compliance or application compatibility.
    Windows fixes: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705
    NET Framework fixes: https://learn.microsoft.com/dotnet/framework/release-notes/2026/12-08-december-cumulative-update
    Release detection: https://learn.microsoft.com/dotnet/framework/install/how-to-determine-which-versions-are-installed
.EXAMPLE
    & 'C:\Scripts\TestRotate.ps1' -CsvPath 'C:\Scripts\servers.csv' -OutputCsv 'C:\Scripts\report.csv'

    Report-only on every server, using the current credentials. No key changes or IIS restart.
.EXAMPLE
    & 'C:\Scripts\TestRotate.ps1' -CsvPath 'C:\Scripts\servers.csv' -Credential (Get-Credential) -UseSSL `
        -Apply -KeyMode Replace -OutputCsv 'C:\Scripts\rotation.csv'

    Confirm the batch once, then validate each server and rotate only passing targets.
    Replace generates keys independently on each server: do not use this to coordinate a web farm.
.PARAMETER CsvPath
    Local CSV with a ComputerName column. Enables sequential remote mode.
.PARAMETER Credential
    Optional credentials for WinRM. Never stored in CSV or output.
.PARAMETER Authentication
    WinRM authentication: Default, Kerberos or Negotiate.
.PARAMETER UseSSL
    Use HTTPS for WinRM; certificate validation remains enabled.
.PARAMETER OutputCsv
    Optional local output summary. Parent directory must exist; input and script cannot be overwritten.
.PARAMETER Apply
    Explicitly enable rotation after verification. CSV mode defaults to report-only without this switch.
.PARAMETER KeyMode
    Remove or Replace. Neither mode synchronizes keys across servers.
.PARAMETER Force
    Repeat a previous rotation. Cannot bypass prerequisites.
.PARAMETER PassThru
    Local mode: emit only the structured result without the interactive inventory prompt or a Datto UDF write.
    Apply still honors Confirm and WhatIf.
.PARAMETER Confirm
    Control the batch rotation confirmation. Suppress only after obtaining maintenance approval.
.PARAMETER WhatIf
    With Apply, describe the operation without rotating; CSV mode does not contact targets.
#>

[CmdletBinding(DefaultParameterSetName = 'Local', SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Batch')]
    [ValidateNotNullOrEmpty()][string]$CsvPath,
    [Parameter(ParameterSetName = 'Batch')][pscredential]$Credential,
    [Parameter(ParameterSetName = 'Batch')][ValidateSet('Default', 'Kerberos', 'Negotiate')][string]$Authentication = 'Default',
    [Parameter(ParameterSetName = 'Batch')][switch]$UseSSL,
    [Parameter(ParameterSetName = 'Batch')][string]$OutputCsv,
    [switch]$Apply,
    [ValidateSet('Remove', 'Replace')][string]$KeyMode = 'Remove',
    [switch]$Force,
    [Parameter(ParameterSetName = 'Local')][switch]$PassThru
)

function Get-RegValue {
    param([string]$Path, [string]$Name)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try {
        $key = $base.OpenSubKey($Path)
        if ($null -eq $key) { return $null }
        try { $key.GetValue($Name) } finally { $key.Close() }
    } finally { $base.Close() }
}

function Test-RegKey {
    param([string]$Path)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try {
        $key = $base.OpenSubKey($Path)
        if ($null -eq $key) { return $false }
        $key.Close()
        $true
    } finally { $base.Close() }
}

function Test-Truthy { param($Value) [string]$Value -match '^(1|true|yes)$' }

function Get-ServerProfile {
    param([int]$Build)
    # .NET 3.5 file floors are OS-specific; .NET 4.x is selected from the installed Release.
    switch ($Build) {
        14393 { @{ Name = 'Server 2016'; UBR = 9784; MinRelease = 394802; MaxRelease = 533320; Net2MSRC = '2.0.50727.8990'; Net2VEX = '2.0.50727.9077'; Hotpatch = @() } }
        17763 { @{ Name = 'Server 2019'; UBR = 9623; MinRelease = 461808; MaxRelease = 533320; Net2MSRC = '2.0.50727.9077'; Net2VEX = '2.0.50727.9077'; Hotpatch = @() } }
        20348 { @{ Name = 'Server 2022'; UBR = 6016; MinRelease = 528040; MaxRelease = $null; Net2MSRC = '2.0.50727.9192'; Net2VEX = '2.0.50727.9192'; Hotpatch = @() } }
        26100 { @{ Name = 'Server 2025'; UBR = 34029; MinRelease = 533320; MaxRelease = $null; Net2MSRC = '2.0.50727.9192'; Net2VEX = '2.0.50727.9192'; Hotpatch = @('KB5134633', 'KB5143439', 'KB5143588') } }
        default { return $null }
    }
}

function Get-RotationVerification {
    $ErrorActionPreference = 'Stop'
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $cv = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $ubr = Get-RegValue $cv 'UBR'
    if ($null -eq $ubr) { throw 'Windows UBR is unavailable; cannot verify the baseline.' }
    $build = [version]('{0}.{1}' -f $os.BuildNumber, $ubr)
    $iis = Get-RegValue 'SOFTWARE\Microsoft\InetStp' 'VersionString'
    $server = (Get-RegValue $cv 'InstallationType') -like 'Server*'
    $profile = Get-ServerProfile -Build ([int]$os.BuildNumber)
    $windowsMet = $false
    $requiredBuild = $null
    $evidence = 'unsupported Windows Server build'
    if ($server -and $profile) {
        $requiredBuild = [version]('{0}.{1}' -f $os.BuildNumber, $profile.UBR)
        $windowsMet = $build -ge $requiredBuild
        $evidence = "requires $($profile.Name) build $requiredBuild+; installed $build"
        if (-not $windowsMet -and $profile.Hotpatch.Count) {
            $installedKBs = @(Get-CimInstance -ClassName Win32_QuickFixEngineering -ErrorAction Stop |
                Select-Object -ExpandProperty HotFixID)
            $accepted = @($profile.Hotpatch | Where-Object { $installedKBs -contains $_ })
            $windowsMet = $accepted.Count -gt 0
            $evidence += "; accepted hotpatches installed: $($accepted -join ', ')"
        }
    }
    $summary = [pscustomobject]@{
        Server = $env:COMPUTERNAME
        OS = $os.Caption
        Build = $build
        Profile = $(if ($profile -and $server) { $profile.Name } else { 'Unsupported' })
        RequiredHistoricalBuild = $requiredBuild
        WindowsBaselineMet = $windowsMet
        WindowsBaselineEvidence = $evidence
        NETRelease = $null
        NET4Floor = $null
        IISVersion = $iis
        LastBoot = $os.LastBootUpTime
    }
    $checks = @(
        [pscustomobject]@{ Check = 'WindowsBaseline'; Met = $summary.WindowsBaselineMet; Detail = $evidence }
        [pscustomobject]@{ Check = 'IISInstalled'; Met = -not [string]::IsNullOrWhiteSpace($iis); Detail = "IIS version: $iis" }
    )
    if (-not $summary.WindowsBaselineMet -or -not $checks[1].Met) {
        return [pscustomobject]@{ Passed = $false; Summary = $summary; Checks = $checks; Packages = @(); NetResults = @(); Reboot = $null }
    }

    $packages = @(Get-WindowsPackage -Online -ErrorAction Stop |
        Where-Object { $_.PackageState -eq 'Installed' -and $_.PackageName -match 'RollupFix|NetFx|DotNetRollup|513' } |
        Select-Object PackageName, PackageState, InstallTime)
    $release = Get-RegValue 'SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' 'Release'
    if ($null -eq $release) { throw '.NET Framework Release is unavailable; cannot verify the baseline.' }
    $net35 = (Get-WindowsFeature NET-Framework-Core -ErrorAction Stop).InstallState
    $releaseSupported = $release -ge $profile.MinRelease -and ($null -eq $profile.MaxRelease -or $release -lt $profile.MaxRelease)
    $net4Floor = switch ($release) {
        { $_ -ge 533320 } { [version]'4.8.9366.0'; break }
        { $_ -ge 528040 } { [version]'4.8.4813.0'; break }
        { $_ -ge 394802 } { [version]'4.7.4152.0'; break }
        default { $null }
    }
    $summary.NETRelease = $release
    $summary.NET4Floor = $net4Floor
    $checks += [pscustomobject]@{
        Check = 'NETConfiguration'
        Met = ($releaseSupported -and $net35 -eq 'Installed')
        Detail = "$($profile.Name) requires a supported NET Release >= $($profile.MinRelease) and NET 3.5 Installed; Release $release, NET 3.5 $net35"
    }

    $files = @(
        'Framework\v2.0.50727\System.Web.dll',
        'Framework64\v2.0.50727\System.Web.dll',
        'Framework\v4.0.30319\System.Web.dll',
        'Framework64\v4.0.30319\System.Web.dll'
    )
    $netResults = @(foreach ($file in $files) {
        if (-not $releaseSupported) { continue }
        $path = Join-Path $env:windir "Microsoft.NET\$file"
        $info = (Get-Item -LiteralPath $path -ErrorAction Stop).VersionInfo
        $version = [version]('{0}.{1}.{2}.{3}' -f $info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart)
        if ($file -like '*\v2.0.50727\*') {
            $msrc = [version]$profile.Net2MSRC
            $vex = [version]$profile.Net2VEX
        } else {
            $msrc = $net4Floor
            $vex = $net4Floor
        }
        [pscustomobject]@{
            File = $file
            Installed = $version
            MSRCFloor = $msrc
            VEXFloor = $vex
            MSRCMet = ($version -ge $msrc)
            VEXMet = ($version -ge $vex)
        }
    })
    foreach ($net in $netResults) {
        $checks += [pscustomobject]@{
            Check = $net.File
            Met = ($net.MSRCMet -and $net.VEXMet)
            Detail = "installed $($net.Installed); MSRC >= $($net.MSRCFloor); VEX >= $($net.VEXFloor)"
        }
    }
    $smPath = 'SYSTEM\CurrentControlSet\Control\Session Manager'
    $reboot = [pscustomobject]@{
        Server = $env:COMPUTERNAME
        CBSRebootPending = Test-RegKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
        WURebootPending = Test-RegKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
        PendingFileRename = [bool](Get-RegValue $smPath 'PendingFileRenameOperations')
        PendingFileRename2 = [bool](Get-RegValue $smPath 'PendingFileRenameOperations2')
        LastBoot = $os.LastBootUpTime
    }
    $pending = $reboot.CBSRebootPending -or $reboot.WURebootPending -or $reboot.PendingFileRename -or $reboot.PendingFileRename2
    $checks += [pscustomobject]@{ Check = 'NoPendingReboot'; Met = -not $pending; Detail = "pending reboot or file rename: $pending" }
    [pscustomobject]@{
        Passed = @($checks | Where-Object { -not $_.Met }).Count -eq 0
        Summary = $summary
        Checks = $checks
        Packages = $packages
        NetResults = $netResults
        Reboot = $reboot
    }
}

function Read-Xml {
    param([string]$Path)
    $doc = New-Object System.Xml.XmlDocument
    $doc.PreserveWhitespace = $true
    $doc.Load($Path)
    , $doc
}

function Get-ConfigFile {
    param([xml]$Ahc)
    $files = New-Object System.Collections.Generic.List[string]
    foreach ($vd in $Ahc.SelectNodes('//sites/site/application/virtualDirectory')) {
        $pp = $vd.GetAttribute('physicalPath')
        if (-not $pp) { continue }
        $wc = Join-Path ([Environment]::ExpandEnvironmentVariables($pp)) 'web.config'
        if ($files -notcontains $wc) { $files.Add($wc) }
    }
    $fw = "$env:windir\Microsoft.NET"
    foreach ($f in "$fw\Framework64\v4.0.30319\Config\web.config", "$fw\Framework\v4.0.30319\Config\web.config",
                   "$fw\Framework64\v2.0.50727\CONFIG\web.config", "$fw\Framework\v2.0.50727\CONFIG\web.config") {
        if ($files -notcontains $f) { $files.Add($f) }
    }
    $files | Where-Object { Test-Path -LiteralPath $_ }
}

function Get-KeyInventory {
    param([string[]]$Files)
    foreach ($f in $Files) {
        try { $doc = Read-Xml $f }
        catch { [pscustomobject]@{ File = $f; Kind = 'unreadable'; Detail = 'could not read or parse; check by hand' }; continue }
        foreach ($mk in $doc.SelectNodes("//*[local-name()='machineKey']")) {
            $v = $mk.GetAttribute('validationKey')
            $d = $mk.GetAttribute('decryptionKey')
            if ($mk.GetAttribute('configProtectionProvider')) {
                [pscustomobject]@{ File = $f; Kind = 'encrypted'; Detail = 'encrypted machineKey section; rotate by hand' }
            } elseif (($v -and $v -notlike 'AutoGenerate*') -or ($d -and $d -notlike 'AutoGenerate*')) {
                [pscustomobject]@{ File = $f; Kind = 'explicit'; Detail = 'machineKey written into the file' }
            }
        }
        foreach ($cs in $doc.SelectNodes("//*[local-name()='connectionStrings']")) {
            if ($cs.GetAttribute('configProtectionProvider')) {
                [pscustomobject]@{ File = $f; Kind = 'password'; Detail = 'encrypted connectionStrings section; check for passwords by hand' }
                continue
            }
            foreach ($add in $cs.SelectNodes("*[local-name()='add']")) {
                if ($add.GetAttribute('connectionString') -match '(?i)(^|;)\s*(password|pwd)\s*=') {
                    [pscustomobject]@{ File = $f; Kind = 'password'; Detail = "connection string '$($add.GetAttribute('name'))' contains a password" }
                }
            }
        }
    }
}

function Get-AppPoolAccount {
    param([xml]$Ahc)
    $defType = 'ApplicationPoolIdentity'
    $defUser = $null
    $def = $Ahc.SelectSingleNode('//applicationPools/applicationPoolDefaults/processModel')
    if ($def) {
        if ($def.GetAttribute('identityType')) { $defType = $def.GetAttribute('identityType') }
        $defUser = $def.GetAttribute('userName')
    }
    foreach ($p in $Ahc.SelectNodes('//applicationPools/add')) {
        $name = $p.GetAttribute('name')
        $pm = $p.SelectSingleNode('processModel')
        $type = $defType
        $user = $defUser
        if ($pm -and $pm.GetAttribute('identityType')) { $type = $pm.GetAttribute('identityType') }
        if ($pm -and $pm.GetAttribute('userName')) { $user = $pm.GetAttribute('userName') }
        $sid = $null
        try {
            switch ($type) {
                'LocalSystem' { $sid = 'S-1-5-18' }
                'LocalService' { $sid = 'S-1-5-19' }
                'NetworkService' { $sid = 'S-1-5-20' }
                'SpecificUser' { $acct = $user }
                default { $acct = "IIS APPPOOL\$name" }
            }
            if (-not $sid) {
                $sid = (New-Object System.Security.Principal.NTAccount $acct).Translate([System.Security.Principal.SecurityIdentifier]).Value
            }
        } catch { $sid = $null }
        [pscustomobject]@{ Pool = $name; Identity = $type; Sid = $sid; KeysFound = 0; Cleared = '' }
    }
}

function Invoke-AutoGenValue {
    param([Microsoft.Win32.RegistryKey]$Root, [string]$SubKey, [switch]$Delete)
    $k = $Root.OpenSubKey($SubKey, [bool]$Delete)
    if ($null -eq $k) { return 0 }
    try {
        $names = @($k.GetValueNames() | Where-Object { $_ -like 'AutoGenKey*' })
        if ($Delete) { foreach ($v in $names) { $k.DeleteValue($v) } }
        $names.Count
    } finally { $k.Close() }
}

function Invoke-AutoGenKey {
    param([string]$Sid, [string]$SysDir, [switch]$Delete)
    $n = 0
    $versions = '4.0.30319.0', '2.0.50727.0'
    foreach ($view in 'Registry64', 'Registry32') {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view)
        try {
            foreach ($ver in $versions) { $n += Invoke-AutoGenValue $hklm "SOFTWARE\Microsoft\ASP.NET\$ver\AutoGenKeys\$Sid" -Delete:$Delete }
        } finally { $hklm.Close() }
    }
    $hku = [Microsoft.Win32.RegistryKey]::OpenBaseKey('Users', 'Registry64')
    try {
        $root = $null
        $loaded = $null
        $probe = $hku.OpenSubKey($Sid)
        if ($probe) {
            $probe.Close()
            $root = $Sid
        } elseif ($Delete) {
            $prof = Get-RegValue "SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$Sid" 'ProfileImagePath'
            if ($prof) {
                $hive = Join-Path ([Environment]::ExpandEnvironmentVariables($prof)) 'NTUSER.DAT'
                if (Test-Path -LiteralPath $hive) {
                    $tmp = 'IISKeyRotate_' + ($Sid -replace '-', '_')
                    $p = Start-Process -FilePath "$SysDir\reg.exe" -ArgumentList "load `"HKU\$tmp`" `"$hive`"" -Wait -PassThru -WindowStyle Hidden
                    if ($p.ExitCode -eq 0) { $root = $tmp; $loaded = $tmp }
                    else { throw "registry load failed for $Sid (exit $($p.ExitCode))" }
                }
            }
        }
        if ($root) {
            try {
                foreach ($ver in $versions) {
                    foreach ($sw in 'Software', 'Software\WOW6432Node') {
                        $n += Invoke-AutoGenValue $hku "$root\$sw\Microsoft\ASP.NET\$ver" -Delete:$Delete
                    }
                }
            } finally {
                if ($loaded) {
                    [GC]::Collect(); [GC]::WaitForPendingFinalizers()
                    foreach ($i in 1..3) {
                        $p = Start-Process -FilePath "$SysDir\reg.exe" -ArgumentList "unload `"HKU\$loaded`"" -Wait -PassThru -WindowStyle Hidden
                        if ($p.ExitCode -eq 0) { break }
                        Start-Sleep -Seconds 2
                    }
                    if ($p.ExitCode -ne 0) { throw "registry unload failed for $Sid (exit $($p.ExitCode))" }
                }
            }
        }
    } finally { $hku.Close() }
    $n
}

function New-HexKey {
    param([int]$Bytes)
    $b = New-Object byte[] $Bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($b) } finally { $rng.Dispose() }
    -join ($b | ForEach-Object { $_.ToString('X2') })
}

function Set-RotationMarker {
    param([string]$KeyMode)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try {
        $key = $base.CreateSubKey('SOFTWARE\Axon\IISKeyRotate')
        try {
            $key.SetValue('RotatedAt', (Get-Date -Format 'yyyy-MM-dd HH:mm'), [Microsoft.Win32.RegistryValueKind]::String)
            $key.SetValue('KeyMode', $KeyMode, [Microsoft.Win32.RegistryValueKind]::String)
        } finally { $key.Close() }
    } finally { $base.Close() }
}

function Invoke-Rotation {
    param([switch]$Apply)
    $ErrorActionPreference = 'Stop'
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { $sysDir = "$env:windir\Sysnative" }
    else { $sysDir = "$env:windir\System32" }
    $force = Test-Truthy $env:Force
    $keyMode = 'Remove'
    if (-not [string]::IsNullOrWhiteSpace($env:KeyMode)) {
        $keyMode = $env:KeyMode.Trim()
        if ($keyMode -notin 'Remove', 'Replace') { throw 'KeyMode must be Remove or Replace.' }
        $keyMode = if ($keyMode -eq 'Replace') { 'Replace' } else { 'Remove' }
    }
    $r = [pscustomobject]@{
        Status = ''; Detail = ''; Gate = ''; KeyMode = $keyMode
        Items = @(); Pools = @(); Backup = $null; Verification = $null
    }
    $r.Verification = Get-RotationVerification
    $r.Gate = "build $($r.Verification.Summary.Build); strict $($r.Verification.Summary.Profile) baseline"
    if (-not $r.Verification.Passed) {
        $failed = @($r.Verification.Checks | Where-Object { -not $_.Met } | ForEach-Object { $_.Check })
        $r.Status = 'BLOCKED'; $r.Detail = "prerequisites not met: $($failed -join ', '); no rotation performed"
        return $r
    }
    if (-not (Get-Service -Name W3SVC -ErrorAction SilentlyContinue)) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = 'IIS is not installed; nothing to rotate'; return $r
    }
    if (Get-Service -Name SPTimerV4 -ErrorAction SilentlyContinue) {
        $r.Status = 'OUT_OF_SCOPE'; $r.Detail = "SharePoint server: use SharePoint's own machine key rotation"; return $r
    }
    [xml]$ahc = Get-Content -LiteralPath "$sysDir\inetsrv\config\applicationHost.config" -Raw -ErrorAction Stop
    $r.Items = @(Get-KeyInventory -Files @(Get-ConfigFile $ahc))
    $r.Pools = @(Get-AppPoolAccount $ahc)
    foreach ($p in $r.Pools) {
        if (-not $p.Sid) { $p.KeysFound = 'account not found'; continue }
        try { $p.KeysFound = Invoke-AutoGenKey -Sid $p.Sid -SysDir $sysDir }
        catch { $p.KeysFound = 'could not read' }
    }
    $incomplete = @($r.Items | Where-Object { $_.Kind -in 'unreadable', 'encrypted' })
    $unknownPools = @($r.Pools | Where-Object { -not $_.Sid -or $_.KeysFound -eq 'could not read' })
    if ($incomplete.Count -or $unknownPools.Count) {
        $r.Status = 'BLOCKED'; $r.Detail = 'configuration or pool key inventory is incomplete; review reported entries by hand'
        return $r
    }
    $explicitFiles = @($r.Items | Where-Object { $_.Kind -eq 'explicit' } | ForEach-Object { $_.File } | Sort-Object -Unique)
    $marker = Get-RegValue 'SOFTWARE\Axon\IISKeyRotate' 'RotatedAt'
    if ($marker -and -not $force) {
        $r.Status = 'ALREADY_DONE'; $r.Detail = "keys rotated $marker; Force = true rotates again"; return $r
    }
    if (-not $Apply) {
        $passCount = @($r.Items | Where-Object { $_.Kind -eq 'password' }).Count
        $r.Status = 'REPORT_ONLY'
        $r.Detail = 'all prerequisites met; explicit keys in {0} file(s), passwords in {1} connection string(s), {2} app pool(s); not rotated' -f $explicitFiles.Count, $passCount, $r.Pools.Count
        return $r
    }

    $r.Backup = Join-Path $env:windir ('Temp\IISKeyRotate\' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $r.Backup -ErrorAction Stop | Out-Null
    $acl = Start-Process -FilePath "$sysDir\icacls.exe" -ArgumentList "`"$($r.Backup)`" /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F" -Wait -PassThru -WindowStyle Hidden
    if ($acl.ExitCode -ne 0) {
        $r.Status = 'FAILED'; $r.Detail = "backup ACL protection failed (exit $($acl.ExitCode)); no rotation performed"
        return $r
    }
    $newKeys = @{}
    $stopTried = $false
    $problem = $null
    $iisServices = @(Get-Service -Name 'WAS', 'W3SVC', 'AppHostSvc', 'IISADMIN', 'FTPSVC', 'W3LOGSVC', 'WMSVC' -ErrorAction SilentlyContinue |
        Where-Object { $_.Status -eq 'Running' } | ForEach-Object { $_.Name })
    try {
        $fileIndex = 0
        foreach ($f in $explicitFiles) {
            $fileIndex++
            Copy-Item -LiteralPath $f -Destination (Join-Path $r.Backup ("$fileIndex-" + ($f -replace '[:\\/]', '_'))) -ErrorAction Stop
            $doc = Read-Xml $f
            foreach ($mk in $doc.SelectNodes("//*[local-name()='machineKey']")) {
                if ($mk.GetAttribute('configProtectionProvider')) { continue }
                $v = $mk.GetAttribute('validationKey')
                $d = $mk.GetAttribute('decryptionKey')
                $vSet = $v -and $v -notlike 'AutoGenerate*'
                $dSet = $d -and $d -notlike 'AutoGenerate*'
                if (-not ($vSet -or $dSet)) { continue }
                if ($keyMode -eq 'Remove') {
                    if ($vSet) { $mk.SetAttribute('validationKey', 'AutoGenerate,IsolateApps') }
                    if ($dSet) { $mk.SetAttribute('decryptionKey', 'AutoGenerate,IsolateApps') }
                } else {
                    $tag = "$v|$d"
                    if (-not $newKeys.ContainsKey($tag)) {
                        $dBytes = switch -Regex ($mk.GetAttribute('decryption')) { '^\s*3DES\s*$' { 24 } '^\s*DES\s*$' { 8 } default { 32 } }
                        $newKeys[$tag] = @{ V = New-HexKey 64; D = New-HexKey $dBytes }
                    }
                    if ($vSet) { $mk.SetAttribute('validationKey', $newKeys[$tag].V) }
                    if ($dSet) { $mk.SetAttribute('decryptionKey', $newKeys[$tag].D) }
                }
            }
            $doc.Save($f)
            foreach ($i in $r.Items) {
                if ($i.File -eq $f -and $i.Kind -eq 'explicit') {
                    $i.Detail = "machineKey written into the file: $(if ($keyMode -eq 'Remove') { 'now auto-generated' } else { 'replaced' })"
                }
            }
        }
        $stopTried = $true
        $p = Start-Process -FilePath "$sysDir\iisreset.exe" -ArgumentList '/stop' -Wait -PassThru -WindowStyle Hidden
        if ($p.ExitCode -ne 0) { throw "iisreset /stop failed (exit $($p.ExitCode)); auto-generated keys not cleared, review before rerunning" }
        foreach ($pool in $r.Pools) {
            try { $null = Invoke-AutoGenKey -Sid $pool.Sid -SysDir $sysDir -Delete; $pool.Cleared = 'yes' }
            catch { $pool.Cleared = "FAILED: $($_.Exception.Message)"; $problem = 'could not clear every auto-generated key' }
        }
    } catch {
        $problem = $_.Exception.Message
    } finally {
        if ($stopTried) {
            $p = Start-Process -FilePath "$sysDir\iisreset.exe" -ArgumentList '/start' -Wait -PassThru -WindowStyle Hidden
            $startExit = $p.ExitCode
            $down = @()
            foreach ($name in $iisServices) {
                $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
                if (-not $svc) { $down += $name; continue }
                if ($svc.Status -eq 'Running') { continue }
                try {
                    Start-Service -Name $name -ErrorAction Stop
                    $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
                } catch { $down += $name }
            }
            if ($startExit -ne 0 -or $down.Count) {
                $msg = "IIS restart requires review (exit $startExit; services not running: $($down -join ', '))"
                $problem = $(if ($problem) { "$problem; $msg" } else { $msg })
            } elseif ($problem) { $problem += '; IIS was started again' }
        }
    }
    if ($problem) {
        $r.Status = 'FAILED'; $r.Detail = $problem
    } else {
        Set-RotationMarker -KeyMode $keyMode
        $r.Status = 'DONE'
        $r.Detail = '{0} config file(s) changed ({1}), auto-generated keys cleared for {2} app pool(s); users must sign in again' -f $explicitFiles.Count, $keyMode, $r.Pools.Count
    }
    $r
}

function Test-Interactive {
    if (-not [Environment]::UserInteractive) { return $false }
    if ($Host.Name -notin 'ConsoleHost', 'Windows PowerShell ISE Host') { return $false }
    if ($null -ne (Get-Variable PSSenderInfo -ErrorAction SilentlyContinue)) { return $false }
    foreach ($a in [Environment]::GetCommandLineArgs()) { if ($a -match '^-noni') { return $false } }
    $true
}

function Get-ResultLine {
    param($Res)
    'RESULT: {0} | Host: {1} | {2} | key mode {3} | {4}' -f $Res.Status, $env:COMPUTERNAME, $Res.Gate, $Res.KeyMode, $Res.Detail
}

function Show-Result {
    param($Res, [string]$Line)
    Write-Output $Line
    if (-not $Res) { return }
    if ($Res.Verification) {
        Write-Output 'Windows baseline:'
        $Res.Verification.Summary | Format-List | Out-String | Write-Output
        Write-Output 'Installed packages (informational):'
        $Res.Verification.Packages | Format-Table -AutoSize -Wrap | Out-String -Width 250 | Write-Output
        Write-Output '.NET DLL verification:'
        $Res.Verification.NetResults | Format-Table -AutoSize | Out-String -Width 250 | Write-Output
        Write-Output 'Reboot indicators:'
        $Res.Verification.Reboot | Format-List | Out-String | Write-Output
        Write-Output 'All required checks:'
        $Res.Verification.Checks | Format-Table -AutoSize -Wrap | Out-String -Width 250 | Write-Output
    }
    if ($Res.Items.Count) {
        Write-Output 'Configuration findings (passwords are reported, not changed):'
        $Res.Items | Format-Table File, Kind, Detail -AutoSize | Out-String -Width 250 | Write-Output
    }
    if ($Res.Pools.Count) {
        Write-Output 'Application pools (auto-generated keys):'
        $Res.Pools | Format-Table Pool, Identity, KeysFound, Cleared -AutoSize | Out-String -Width 250 | Write-Output
    }
    if ($Res.Backup) { Write-Output "Backup directory (verify permissions and recovery): $($Res.Backup)" }
}

function Invoke-RotationBatch {
    [CmdletBinding()]
    param(
        [string]$CsvPath, [string]$ScriptPath, [pscredential]$Credential,
        [string]$Authentication, [switch]$UseSSL, [string]$OutputCsv,
        [switch]$Apply, [string]$KeyMode, [switch]$Force
    )
    $ErrorActionPreference = 'Stop'
    $inputPath = (Resolve-Path -LiteralPath $CsvPath -ErrorAction Stop).ProviderPath
    if ($OutputCsv) {
        $outputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputCsv)
        if ($outputPath -eq $inputPath -or $outputPath -eq $ScriptPath) { throw 'OutputCsv cannot overwrite the input CSV or this script.' }
        if (-not (Test-Path -LiteralPath (Split-Path -Parent $outputPath) -PathType Container)) { throw 'OutputCsv parent directory does not exist.' }
    }
    $rows = @(Import-Csv -LiteralPath $inputPath -ErrorAction Stop)
    if (-not $rows.Count -or $rows[0].PSObject.Properties.Name -notcontains 'ComputerName') {
        throw 'CSV must contain at least one row and a ComputerName column.'
    }
    $targets = New-Object System.Collections.Generic.List[string]
    foreach ($row in $rows) {
        $target = ([string]$row.ComputerName).Trim()
        if (-not $target -or $target -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$') {
            throw 'CSV contains a blank or invalid ComputerName; no servers were contacted.'
        }
        if ($targets -notcontains $target) { $targets.Add($target) }
    }
    $source = Get-Content -LiteralPath $ScriptPath -Raw -ErrorAction Stop
    $remote = {
        param([string]$Source, [bool]$ApplyFlag, [string]$Mode, [bool]$ForceFlag)
        & ([scriptblock]::Create($Source)) -Apply:$ApplyFlag -KeyMode $Mode -Force:$ForceFlag -PassThru -Confirm:$false
    }
    $results = @(foreach ($target in $targets) {
        $session = $null
        try {
            $options = @{
                ComputerName = $target
                ConfigurationName = 'Microsoft.PowerShell'
                Authentication = $Authentication
                SessionOption = New-PSSessionOption -OpenTimeout 30000 -OperationTimeout 180000
                ErrorAction = 'Stop'
            }
            if ($null -ne $Credential) { $options.Credential = $Credential }
            if ($UseSSL) { $options.UseSSL = $true }
            $session = New-PSSession @options
            $reply = @(Invoke-Command -Session $session -ScriptBlock $remote -ArgumentList $source, ([bool]$Apply), $KeyMode, ([bool]$Force) -ErrorAction Stop)
            if ($reply.Count -ne 1 -or $reply[0].Status -notin 'DONE', 'ALREADY_DONE', 'FAILED', 'BLOCKED', 'OUT_OF_SCOPE', 'ERROR', 'REPORT_ONLY') {
                throw 'Remote execution did not return exactly one valid result; inspect the target before rerunning.'
            }
            $result = $reply[0]
            $result | Add-Member -NotePropertyName ComputerName -NotePropertyValue $target -Force
            $result
        } catch {
            [pscustomobject]@{
                ComputerName = $target; Status = 'ERROR'; Detail = $_.Exception.Message
                Gate = ''; KeyMode = $KeyMode; Items = @(); Pools = @(); Backup = $null; Verification = $null
            }
        } finally {
            if ($null -ne $session) { Remove-PSSession -Session $session -ErrorAction Continue }
        }
    })
    if ($OutputCsv) {
        $results | Select-Object ComputerName, Status, Detail, Gate, KeyMode, Backup,
            @{ Name = 'OS'; Expression = { $_.Verification.Summary.OS } },
            @{ Name = 'Profile'; Expression = { $_.Verification.Summary.Profile } },
            @{ Name = 'Build'; Expression = { $_.Verification.Summary.Build } },
            @{ Name = 'FailedChecks'; Expression = { ($_.Verification.Checks | Where-Object { -not $_.Met } | ForEach-Object { $_.Check }) -join '; ' } } |
            Export-Csv -LiteralPath $outputPath -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
    }
    $results
}

if ($PSCmdlet.ParameterSetName -eq 'Batch') {
    try {
        if ($Apply -and -not $PSCmdlet.ShouldProcess($CsvPath, 'Verify and rotate machine keys on all passing CSV targets; IIS restarts and sessions are invalidated')) { return }
        Invoke-RotationBatch -CsvPath $CsvPath -ScriptPath $PSCommandPath -Credential $Credential `
            -Authentication $Authentication -UseSSL:$UseSSL -OutputCsv $OutputCsv -Apply:$Apply -KeyMode $KeyMode -Force:$Force
    } catch { Write-Error -ErrorRecord $_; if ($PSCommandPath) { exit 4 } }
    return
}

if ($PSBoundParameters.ContainsKey('Force')) { $env:Force = [string][bool]$Force }
if ($PSBoundParameters.ContainsKey('KeyMode')) { $env:KeyMode = $KeyMode }
$exitCodes = @{ DONE = 0; ALREADY_DONE = 0; FAILED = 1; BLOCKED = 2; OUT_OF_SCOPE = 3; ERROR = 4; REPORT_ONLY = 6 }
$ask = -not $PassThru -and -not $PSBoundParameters.ContainsKey('Apply') -and [string]::IsNullOrWhiteSpace($env:Apply) -and (Test-Interactive)
$doApply = if ($PSBoundParameters.ContainsKey('Apply')) { [bool]$Apply } else { Test-Truthy $env:Apply }
if ($doApply -and -not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Verify and rotate IIS machine keys')) { return }
try { $res = Invoke-Rotation -Apply:$doApply; $line = Get-ResultLine $res }
catch { $res = $null; $line = "RESULT: ERROR | Host: $env:COMPUTERNAME | $($_.Exception.Message)" }
if ($PassThru) {
    if ($res) {
        $res | Add-Member -NotePropertyName ComputerName -NotePropertyValue $env:COMPUTERNAME -Force
        $res
    } else {
        [pscustomobject]@{
            ComputerName = $env:COMPUTERNAME; Status = 'ERROR'; Detail = $line
            Gate = ''; KeyMode = $KeyMode; Items = @(); Pools = @(); Backup = $null; Verification = $null
        }
    }
    return
}
Show-Result $res $line

if ($ask -and $res -and $res.Status -eq 'REPORT_ONLY') {
    $answer = Read-Host "Rotate machine keys on $env:COMPUTERNAME? IIS restarts, sessions are invalidated and encrypted data may be affected [y/N]"
    if ($answer -match '^\s*(y|yes)\s*$') {
        try { $res = Invoke-Rotation -Apply; $line = Get-ResultLine $res }
        catch { $res = $null; $line = "RESULT: ERROR | Host: $env:COMPUTERNAME | $($_.Exception.Message)" }
        Show-Result $res $line
    } else { Write-Output 'Not rotated.' }
}
$code = if ($res) { $exitCodes[$res.Status] } else { 4 }
if ($env:ResultUDF -match '^([1-9]|[12][0-9]|30)$') {
    try {
        $udf = ($line -replace '^RESULT: ', '') + (' | {0:yyyy-MM-dd HH:mm}' -f (Get-Date))
        if ($udf.Length -gt 255) { $udf = $udf.Substring(0, 255) }
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
        try {
            $key = $base.CreateSubKey('SOFTWARE\CentraStage')
            try { $key.SetValue("Custom$($env:ResultUDF)", $udf, [Microsoft.Win32.RegistryValueKind]::String) }
            finally { $key.Close() }
        } finally { $base.Close() }
        Write-Output "Datto RMM UDF $($env:ResultUDF): $udf"
    } catch { Write-Output "Could not write UDF $($env:ResultUDF): $($_.Exception.Message)" }
}
if ($PSCommandPath) { exit $code }