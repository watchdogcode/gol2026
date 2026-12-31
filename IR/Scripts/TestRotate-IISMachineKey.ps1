<#
.SYNOPSIS
    Verifies Windows/.NET prerequisites and optionally rotates IIS machine keys locally or from a server CSV.
.DESCRIPTION
    Selects a validation profile from the Windows build and the installed .NET Framework Release:
      Server 2016: Windows 14393.9784+, .NET 4.6.2-4.8, .NET 2.0 floor 2.0.50727.8990.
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
    Both comparisons use the OS-specific file baseline: Server 2016 KB5134786 lists 2.0.50727.8990.
    Do not apply the Server 2019 minimum 2.0.50727.9077 to Server 2016.
    Package inventory is informational; it does not replace the build and DLL checks.
    Any failed check returns BLOCKED without changing configurations, deleting keys or restarting IIS.
    Missing/unreadable prerequisites return ERROR. Verification runs again before confirmed rotation.

    Rotation authorization:
      Without -RotateKeys, report only: never rotate, restart IIS or ask to rotate.
      With -RotateKeys, verify and rotate only passing targets after the safety confirmation.
      -Apply is a compatibility alias for -RotateKeys. The Apply environment variable is ignored.
    Local environment variables (explicit command-line options take precedence):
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
      Without -RotateKeys it reports only, regardless of local or remote Apply environment variables.
      With -RotateKeys it asks once before processing the batch; -Confirm:$false explicitly suppresses this prompt.
      -WhatIf with -RotateKeys performs no remote work. Optional -Credential supplies an in-memory PSCredential;
      otherwise the current account is used. -UseSSL selects HTTPS. -OutputCsv exports a summary.
      Each target emits a structured result with its OS profile, checks, status, detail and backup location.
      Connection/execution failures produce ERROR and processing continues; there are no automatic retries.
      A lost connection can leave an uncertain remote outcome: inspect the target before rerunning.
      Sessions are closed after each target. Batch results do not write Datto UDFs.
      Batch mode uses PassThru on targets, so it does not create individual JSONL action logs.
      OutputCsv is saved on the initiating computer; backups/evidence remain on each target.
      Inspect each result's Status: a completed batch does not mean all servers rotated successfully.

    Run as administrator or SYSTEM using Windows PowerShell 5.1; prefer a 64-bit host.
    Remote targets need WinRM enabled, firewall access and an administrative account allowed by the endpoint.
    Prefer domain/Kerberos or properly configured HTTPS; do not disable TLS checks or use wildcard TrustedHosts.
    SharePoint is excluded. Use a maintenance window, protected backups and a tested recovery plan.
    Remove uses auto-generated keys and is unsuitable for applications requiring fixed/shared keys.
    Replace does not synchronize a web farm. Rotation interrupts IIS and invalidates sessions/ViewState.
    Data encrypted with old keys may become unreadable. Obtain application-owner approval first.

    Original-key evidence is mandatory when rotating:
      Protected backups and evidence are saved under %ProgramData%\IISKeyRotate\Runs\<unique-run>.
      Before stopping IIS or changing any key, every discovered site/application/virtual-directory and
      machine-wide web.config is copied in full, even when it contains no explicit machineKey.
      Each copy is compared to its source with SHA-256. Failure aborts rotation.
      The result's BackupFiles lists original paths, backup paths and hashes; keep these for manual recovery.
      Evidence\config-*.dpapi contains each original configuration, including explicit machine keys.
      Evidence\registry-originals.dpapi contains the captured AutoGenKey* values from HKLM/HKU, with account
      SID, registry view, path, value name, original registry kind and value. Unloaded profiles are inspected.
      Evidence\manifest.json contains source paths, metadata and SHA-256 hashes, never key values.
      DPAPI LocalMachine encryption requires the original server to decrypt. Administrators/SYSTEM-only
      directory permissions are checked. Do not copy these files to untrusted systems or commit them.
      All snapshots are saved and verified before the first configuration change or registry-key deletion.
      IIS is stopped for consistent capture of its generated keys. Failure to save evidence aborts rotation
      and IIS restart is attempted. Preserve the entire run directory and protect the original server's
      recovery material; copying DPAPI files alone to another machine does not make them recoverable.
      Normal configuration backups also contain plaintext secrets, but stay in the same protected run directory.
      Evidence covers discovered configurations and the registry locations used by this script, not every
      effective application key. Retention/deletion must be handled by the operator.

    Individual execution creates an action log in %ProgramData%\IISKeyRotate\Logs\<unique-run>.jsonl.
    Each JSON line records UTC time, server, action and detail: verification results, original snapshots,
    IIS stop/start, configuration changes, key deletion and final outcome. No key/password values are logged.
    A custom -LogPath must be a new file in an existing private directory owned by the caller,
    Administrators or SYSTEM, with protected Administrators/SYSTEM-only grants. Existing logs are not overwritten.
    Log failures are surfaced and abort further work. Diagnostic mode may create logs but never rotates keys.
    PassThru suppresses the automatic log (as used by CSV mode); explicitly supply LogPath to log structured
    individual execution. CSV summaries include the remote Evidence manifest path, not original key values.

    Locations and execution order:
      On a typical Windows installation, ProgramData resolves to C:\ProgramData.
      Individual log: C:\ProgramData\IISKeyRotate\Logs\<yyyyMMdd-HHmmss>-<guid>.jsonl.
      Rotation backups: C:\ProgramData\IISKeyRotate\Runs\<yyyyMMdd-HHmmss>-<guid>\.
      Example backup name: 1-C__inetpub_wwwroot_web.config (index plus sanitized original path).
      Encrypted evidence and manifest are in the run directory's Evidence subdirectory.
      These paths belong to the executing server, including when invoked remotely; files are not
      automatically downloaded. The console prints Action log and Backup directory when available.
      Structured results expose LogPath, Backup, BackupFiles and Evidence.

      1. Open an elevated Windows PowerShell 5.1 console and review maintenance/recovery requirements.
      2. Run without RotateKeys; review the OS profile, every check, inventory and final Status.
      3. Resolve BLOCKED/ERROR results. Force never overrides prerequisites or incomplete inventory.
      4. After approval, run with RotateKeys and the appropriate KeyMode; accept the confirmation.
      5. The script creates protected run directories, backs up every discovered web.config and verifies
         hashes before stopping IIS. It then captures/encrypts original registry keys and saves the manifest.
      6. Only after evidence succeeds does it update explicit configurations and delete generated keys.
         IIS restart is attempted after a stop attempt, including on subsequent failures.
      7. Review final Status, log, backups and application health. Test authentication and affected features.
         Preserve recovery files securely; no automatic restoration or retention cleanup is performed.

      Report-only mode creates no rotation backups/evidence. Individual logs still record diagnostics.
      With RotateKeys, WhatIf or a declined confirmation returns before verification, logging or backups;
      WhatIf describes intent only and is not a prerequisite test. Log initialization errors may leave no log.
      REPORT_ONLY means eligible but not rotated; ALREADY_DONE means the rotation marker prevented a repeat.
      FAILED may mean partial changes; ERROR requires review. Neither status is a successful rotation.
      Numeric exit codes below describe individual execution; CSV consumers must evaluate per-target Status.

    Known operational limitations: no automatic rollback and no complete resolution of machine.config,
    configSource or effective inherited keys. Failures after the first mutation may leave partial changes.
    Encrypted/unreadable inventory entries and unresolved pool accounts block this script.
    Backup ACL command success is checked, but operators must still verify permissions and recovery.
    DONE means no reported rotation error, not that every effective key or application was validated.

    Exit codes: DONE/ALREADY_DONE 0, FAILED 1, BLOCKED 2, OUT_OF_SCOPE 3, ERROR 4, REPORT_ONLY 6.
.EXAMPLE
    $env:Force = 'false'
    $env:ResultUDF = ''
    & 'C:\Scripts\TestRotate-IISMachineKey.ps1'

    Verify and inventory without rotating.
    Server 2016 .NET 2.0 version 2.0.50727.8990 meets its DLL baseline; all other checks still apply.
.EXAMPLE
    $env:Force = 'false'
    $env:ResultUDF = ''
    & 'C:\Scripts\TestRotate-IISMachineKey.ps1' -RotateKeys -KeyMode Remove

    After application-owner approval, verify and rotate only if all checks pass.
    The safety confirmation can be explicitly suppressed with -Confirm:$false.
.NOTES
    Version 1.3, 2026-12-30. Corrected the Server 2016 DLL baseline using the KB5134786 file list.
    Examples assume this file is saved as C:\Scripts\TestRotate-IISMachineKey.ps1; adjust paths as needed.
    Baselines are dated minimums, not proof of current patch compliance or application compatibility.
    Windows fixes: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705
    NET Framework fixes: https://learn.microsoft.com/dotnet/framework/release-notes/2026/12-08-december-cumulative-update
    Release detection: https://learn.microsoft.com/dotnet/framework/install/how-to-determine-which-versions-are-installed
    Server 2016 baseline: https://support.microsoft.com/kb/5134786
    Server 2016 file list: https://go.microsoft.com/fwlink/?LinkId=2391715
.EXAMPLE
    & 'C:\Scripts\TestRotate-IISMachineKey.ps1' -CsvPath 'C:\Scripts\servers.csv' -OutputCsv 'C:\Scripts\report.csv'

    Report-only on every server, using the current credentials. No key changes or IIS restart.
.EXAMPLE
    & 'C:\Scripts\TestRotate-IISMachineKey.ps1' -CsvPath 'C:\Scripts\servers.csv' -Credential (Get-Credential) -UseSSL `
        -RotateKeys -KeyMode Replace -OutputCsv 'C:\Scripts\rotation.csv'

    Confirm the batch once, then validate each server and rotate only passing targets.
    Replace generates keys independently on each server: do not use this to coordinate a web farm.
.EXAMPLE
    Get-Help 'C:\Scripts\TestRotate-IISMachineKey.ps1' -Full
    Get-Help 'C:\Scripts\TestRotate-IISMachineKey.ps1' -Examples
    Get-Help 'C:\Scripts\TestRotate-IISMachineKey.ps1' -Parameter RotateKeys

    Read the complete help, all examples or a specific parameter without executing the script.
.EXAMPLE
    & 'C:\Scripts\TestRotate-IISMachineKey.ps1' -RotateKeys -WhatIf

    Preview the rotation intent only. Does not run checks, create logs/backups, stop IIS or change keys.
    Use a separate run without RotateKeys to actually verify prerequisites.
.EXAMPLE
    $env:ResultUDF = ''
    & 'C:\Scripts\TestRotate-IISMachineKey.ps1' -RotateKeys -KeyMode Replace -Force:$false

    Rotate after approval using newly generated explicit keys, preserving shared-key groupings within
    this server. Requires confirmation and passing checks; creates verified backups and encrypted evidence.
    Does not distribute keys to other servers and is not a coordinated web-farm procedure.
.EXAMPLE
    $env:ResultUDF = ''
    & 'C:\Scripts\TestRotate-IISMachineKey.ps1' -RotateKeys -KeyMode Remove -Force -Confirm:$false

    Repeat a previously recorded rotation in an already approved maintenance window without prompting.
    Force bypasses only the previous-rotation marker, never the safety checks. This is a real rotation.
.EXAMPLE
    $logPath = Join-Path $env:ProgramData ('IISKeyRotate\Logs\verify-' + [guid]::NewGuid().ToString('N') + '.jsonl')
    $env:ResultUDF = ''
    & 'C:\Scripts\TestRotate-IISMachineKey.ps1' -Force:$false -LogPath $logPath

    Verify only and choose a unique log filename. The Logs directory must already exist with the required
    private permissions, for example after a previous individual run with the default log.
    An existing log is rejected rather than overwritten; an ordinary unrestricted folder is not accepted.
.EXAMPLE
    $result = & 'C:\Scripts\TestRotate-IISMachineKey.ps1' -PassThru -Force:$false
    $result | Select-Object ComputerName, Status, Detail
    $result.Verification.Checks | Format-Table -AutoSize

    Collect a structured diagnostic result for automation without an automatic action log or a Datto UDF write.
    Inspect Status rather than expecting a numeric process exit code in PassThru mode.
.EXAMPLE
    $logPath = Join-Path $env:ProgramData ('IISKeyRotate\Logs\rotate-' + [guid]::NewGuid().ToString('N') + '.jsonl')
    $result = & 'C:\Scripts\TestRotate-IISMachineKey.ps1' -RotateKeys -KeyMode Remove -Force:$false `
        -PassThru -LogPath $logPath
    $result | Select-Object Status, Detail, LogPath, Backup, Evidence
    $result.BackupFiles | Format-Table SourcePath, BackupPath, SHA256 -AutoSize

    After maintenance approval, collect a structured rotation result while explicitly retaining an action log.
    The protected Logs parent directory must already exist. Confirmation still applies.
    If blocked, backups/evidence are not created; if unsuccessful, inspect the target before retrying.
.EXAMPLE
    $latestLog = Get-ChildItem -LiteralPath "$env:ProgramData\IISKeyRotate\Logs" -Filter '*.jsonl' -File |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($null -eq $latestLog) { throw 'No action log was found.' }
    Get-Content -LiteralPath $latestLog.FullName | ForEach-Object { $_ | ConvertFrom-Json } |
        Format-Table TimestampUTC, ComputerName, Action, Detail -Wrap

    Read the newest individual JSONL log on the executing server without changing it.
    If multiple operators run the script, use the exact Action log path printed for your execution instead.
.EXAMPLE
    @(
        [pscustomobject]@{ ComputerName = 'srv-iis2016.contoso.local' }
        [pscustomobject]@{ ComputerName = 'srv-iis2019.contoso.local' }
    ) | Export-Csv -LiteralPath 'C:\Scripts\servers.csv' -NoTypeInformation -Encoding UTF8
    $results = & 'C:\Scripts\TestRotate-IISMachineKey.ps1' -CsvPath 'C:\Scripts\servers.csv' `
        -Authentication Kerberos -OutputCsv 'C:\Scripts\verification.csv'
    $results | Select-Object ComputerName, Status, Detail

    Create an example CSV and verify targets sequentially in a domain; use new CSV/report paths to avoid
    overwriting files you want to retain. Parent directories must exist. No rotation or individual target logs.
    The summary is local to the initiating computer. Kerberos requires suitable domain names and connectivity.
.EXAMPLE
    & 'C:\Scripts\TestRotate-IISMachineKey.ps1' -CsvPath 'C:\Scripts\servers.csv' -RotateKeys -WhatIf

    Preview batch intent without reading/contacting targets, creating summaries or changing any keys.
    This does not verify CSV contents, WinRM connectivity or target prerequisites.
.EXAMPLE
    $results = & 'C:\Scripts\TestRotate-IISMachineKey.ps1' -CsvPath 'C:\Scripts\servers.csv' `
        -Credential (Get-Credential) -UseSSL -RotateKeys -KeyMode Remove `
        -OutputCsv 'C:\Scripts\rotation-remove.csv'
    $results | Select-Object ComputerName, Status, Detail, Backup, Evidence
    $results | Where-Object { $_.Status -in 'FAILED', 'BLOCKED', 'ERROR' } |
        Select-Object ComputerName, Status, Detail

    After approval, confirm once and rotate only eligible targets over correctly configured HTTPS WinRM.
    Certificate validation remains enabled. Backups and encrypted evidence stay on each target.
    Review every status; no individual JSONL logs are created by CSV mode, and failed targets are not retried.
.EXAMPLE
    Invoke-Command -ComputerName 'srv-iis2016.contoso.local' -Authentication Kerberos `
        -FilePath 'C:\Scripts\TestRotate-IISMachineKey.ps1'

    Verify a single remote server using the local script file; no prior script copy to the target is required.
    With no RotateKeys argument this never rotates. The default action log is created on the remote server.
    Review the remote ResultUDF environment setting if the optional Datto write must be disabled.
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
    An existing output file can be replaced. Does not download remote backups/evidence or create action logs.
.PARAMETER RotateKeys
    Explicitly enable rotation after verification. Without this switch both local and CSV modes report only.
    Apply is a compatibility alias; environment variables cannot authorize rotation.
.PARAMETER KeyMode
    Remove or Replace. Neither mode synchronizes keys across servers.
.PARAMETER Force
    Repeat a previous rotation. Cannot bypass prerequisites.
.PARAMETER LogPath
    Optional new action-log file for local mode. Default: a unique protected ProgramData log.
    Custom parent directory must already satisfy the documented private permissions.
    Existing files are rejected. Can be combined with PassThru; cannot be combined with CsvPath.
.PARAMETER PassThru
    Local mode: emit only the structured result without the interactive inventory prompt or a Datto UDF write.
    Suppresses the automatic action log unless LogPath is supplied. RotateKeys still honors Confirm and WhatIf.
.PARAMETER Confirm
    Control local or batch rotation confirmation. Suppress only after obtaining maintenance approval.
.PARAMETER WhatIf
    With RotateKeys, describe the operation without rotating; CSV mode does not contact targets.
    Returns before verification, action-log creation or backups. Does not test whether prerequisites pass.
#>

[CmdletBinding(DefaultParameterSetName = 'Local', SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Batch')]
    [ValidateNotNullOrEmpty()][string]$CsvPath,
    [Parameter(ParameterSetName = 'Batch')][pscredential]$Credential,
    [Parameter(ParameterSetName = 'Batch')][ValidateSet('Default', 'Kerberos', 'Negotiate')][string]$Authentication = 'Default',
    [Parameter(ParameterSetName = 'Batch')][switch]$UseSSL,
    [Parameter(ParameterSetName = 'Batch')][string]$OutputCsv,
    [Alias('Apply')][switch]$RotateKeys,
    [ValidateSet('Remove', 'Replace')][string]$KeyMode = 'Remove',
    [switch]$Force,
    [Parameter(ParameterSetName = 'Local')][string]$LogPath,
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
        14393 { @{ Name = 'Server 2016'; UBR = 9784; MinRelease = 394802; MaxRelease = 533320; Net2MSRC = '2.0.50727.8990'; Net2VEX = '2.0.50727.8990'; Hotpatch = @() } }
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
    param(
        [Microsoft.Win32.RegistryKey]$Root, [string]$SubKey, [switch]$Delete,
        [System.Collections.Generic.List[object]]$Evidence, [string]$RootName,
        [string]$RegistryView, [string]$EvidenceSubKey, [string]$AccountSid
    )
    $k = $Root.OpenSubKey($SubKey, [bool]$Delete)
    if ($null -eq $k) { return 0 }
    try {
        $names = @($k.GetValueNames() | Where-Object { $_ -like 'AutoGenKey*' })
        if ($null -ne $Evidence) {
            foreach ($v in $names) {
                $value = $k.GetValue($v, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if ($null -eq $value) { throw 'An auto-generated key could not be captured; rotation is blocked.' }
                $Evidence.Add([pscustomobject]@{
                    Root = $RootName; View = $RegistryView; SubKey = $EvidenceSubKey
                    AccountSid = $AccountSid; Name = $v; Kind = [string]$k.GetValueKind($v); Value = $value
                })
            }
        }
        if ($Delete) { foreach ($v in $names) { $k.DeleteValue($v) } }
        $names.Count
    } finally { $k.Close() }
}

function Invoke-AutoGenKey {
    param(
        [string]$Sid, [string]$SysDir, [switch]$Delete, [switch]$Capture,
        [System.Collections.Generic.List[object]]$Evidence
    )
    if ($Capture -and $null -eq $Evidence) { throw 'Capture requires an evidence collection.' }
    $n = 0
    $versions = '4.0.30319.0', '2.0.50727.0'
    foreach ($view in 'Registry64', 'Registry32') {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view)
        try {
            foreach ($ver in $versions) {
                $subKey = "SOFTWARE\Microsoft\ASP.NET\$ver\AutoGenKeys\$Sid"
                $captureOptions = @{}
                if ($Capture) { $captureOptions = @{ Evidence = $Evidence; RootName = 'HKEY_LOCAL_MACHINE'; RegistryView = $view; EvidenceSubKey = $subKey; AccountSid = $Sid } }
                $n += Invoke-AutoGenValue $hklm $subKey -Delete:$Delete @captureOptions
            }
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
        } elseif ($Delete -or $Capture) {
            $prof = Get-RegValue "SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$Sid" 'ProfileImagePath'
            if ($prof) {
                $hive = Join-Path ([Environment]::ExpandEnvironmentVariables($prof)) 'NTUSER.DAT'
                if (Test-Path -LiteralPath $hive) {
                    $tmp = 'IISKeyRotate_' + [guid]::NewGuid().ToString('N')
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
                        $captureOptions = @{}
                        if ($Capture) {
                            $captureOptions = @{
                                Evidence = $Evidence; RootName = 'HKEY_USERS'; RegistryView = 'Registry64'
                                EvidenceSubKey = "$Sid\$sw\Microsoft\ASP.NET\$ver"; AccountSid = $Sid
                            }
                        }
                        $n += Invoke-AutoGenValue $hku "$root\$sw\Microsoft\ASP.NET\$ver" -Delete:$Delete @captureOptions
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

function Get-EvidenceHash {
    param([byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '') }
    finally { $sha.Dispose() }
}

function Assert-ProtectedRotationDirectory {
    param([string]$Path)
    if ((Get-Item -LiteralPath $Path -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Rotation evidence and log directories cannot be reparse points.'
    }
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $allowed = @('S-1-5-32-544', 'S-1-5-18')
    $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    $caller = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if (-not $acl.AreAccessRulesProtected -or ($owner -notin $allowed -and $owner -ne $caller)) {
        throw 'Rotation directory ownership or inheritance is not trusted.'
    }
    $grants = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.AccessControlType -eq 'Allow' })
    if (@($grants | Where-Object { $_.IdentityReference.Value -notin $allowed }).Count) {
        throw 'Rotation directory grants access to an unauthorized account.'
    }
    foreach ($sid in $allowed) {
        if (-not @($grants | Where-Object {
            $_.IdentityReference.Value -eq $sid -and
            ($_.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) -eq [System.Security.AccessControl.FileSystemRights]::FullControl
        }).Count) { throw 'Rotation directory lacks a required administrator or SYSTEM grant.' }
    }
}

function New-ProtectedRotationDirectory {
    param([string]$Path, [string]$SysDir)
    if (Test-Path -LiteralPath $Path) {
        Assert-ProtectedRotationDirectory -Path $Path
        return
    }
    New-Item -ItemType Directory -Path $Path -ErrorAction Stop | Out-Null
    $p = Start-Process -FilePath "$SysDir\icacls.exe" -ArgumentList "`"$Path`" /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F" -Wait -PassThru -WindowStyle Hidden
    if ($p.ExitCode -ne 0) { throw "Rotation directory ACL command failed (exit $($p.ExitCode))." }
    Assert-ProtectedRotationDirectory -Path $Path
}

function Protect-RotationEvidence {
    param([byte[]]$Bytes, [string]$Path)
    Add-Type -AssemblyName System.Security -ErrorAction Stop
    $encrypted = [System.Security.Cryptography.ProtectedData]::Protect(
        $Bytes, $null, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($encrypted, 0, $encrypted.Length) } finally { $stream.Dispose() }
    $saved = [IO.File]::ReadAllBytes($Path)
    $restored = [System.Security.Cryptography.ProtectedData]::Unprotect(
        $saved, $null, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
    try {
        $originalHash = Get-EvidenceHash -Bytes $Bytes
        if ($originalHash -ne (Get-EvidenceHash -Bytes $restored)) { throw 'Evidence verification failed.' }
        [pscustomobject]@{
            File = [IO.Path]::GetFileName($Path)
            PlaintextSHA256 = $originalHash
            CiphertextSHA256 = Get-EvidenceHash -Bytes $saved
            Bytes = $Bytes.Length
        }
    } finally { [Array]::Clear($restored, 0, $restored.Length) }
}

function Save-ConfigurationEvidence {
    param([string]$SourcePath, [string]$BackupPath, [string]$Directory, [int]$Index)
    $bytes = [IO.File]::ReadAllBytes($BackupPath)
    try {
        $saved = Protect-RotationEvidence -Bytes $bytes -Path (Join-Path $Directory "config-$Index.dpapi")
        $saved | Add-Member -NotePropertyName SourcePath -NotePropertyValue $SourcePath
        $saved | Add-Member -NotePropertyName BackupFile -NotePropertyValue ([IO.Path]::GetFileName($BackupPath))
        $saved
    } finally { [Array]::Clear($bytes, 0, $bytes.Length) }
}

function Save-RegistryEvidence {
    param([System.Collections.Generic.List[object]]$Records, [string]$Directory)
    $xml = [System.Management.Automation.PSSerializer]::Serialize($Records.ToArray(), 10)
    $bytes = [Text.Encoding]::UTF8.GetBytes($xml)
    try { Protect-RotationEvidence -Bytes $bytes -Path (Join-Path $Directory 'registry-originals.dpapi') }
    finally { [Array]::Clear($bytes, 0, $bytes.Length) }
}

function Save-EvidenceManifest {
    param([string]$Directory, [object[]]$Files, [object[]]$Records, $RegistryFile, [string]$KeyMode)
    $manifest = [pscustomobject]@{
        SchemaVersion = 1; ComputerName = $env:COMPUTERNAME
        CapturedAtUTC = [datetime]::UtcNow.ToString('o')
        Protection = 'DPAPI LocalMachine; decrypt only on the source server'
        KeyMode = $KeyMode; ConfigurationFiles = $Files; RegistryFile = $RegistryFile
        RegistryValues = @($Records | Select-Object Root, View, SubKey, AccountSid, Name, Kind)
    }
    $path = Join-Path $Directory 'manifest.json'
    [IO.File]::WriteAllText($path, ($manifest | ConvertTo-Json -Depth 8), (New-Object Text.UTF8Encoding $false))
    $null = [IO.File]::ReadAllText($path) | ConvertFrom-Json -ErrorAction Stop
    $path
}

function Initialize-RotationLog {
    param([string]$Path, [string]$SysDir)
    if (-not $Path) {
        $root = Join-Path $env:ProgramData 'IISKeyRotate'
        New-ProtectedRotationDirectory -Path $root -SysDir $SysDir
        $directory = Join-Path $root 'Logs'
        New-ProtectedRotationDirectory -Path $directory -SysDir $SysDir
        $Path = Join-Path $directory ((Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N') + '.jsonl')
    } else {
        $Path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        Assert-ProtectedRotationDirectory -Path (Split-Path -Parent $Path)
    }
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $stream.Dispose()
    $Path
}

function Write-RotationLog {
    param([string]$Path, [string]$Action, [string]$Detail)
    if (-not $Path) { return }
    $entry = [pscustomobject]@{
        TimestampUTC = [datetime]::UtcNow.ToString('o')
        ComputerName = $env:COMPUTERNAME; Action = $Action; Detail = $Detail
    }
    Add-Content -LiteralPath $Path -Value ($entry | ConvertTo-Json -Compress) -Encoding UTF8 -ErrorAction Stop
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
    param([switch]$Apply, [string]$LogPath)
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
        Items = @(); Pools = @(); Backup = $null; BackupFiles = @()
        Evidence = $null; LogPath = $LogPath; Verification = $null
    }
    Write-RotationLog -Path $LogPath -Action 'VERIFY_START' -Detail "rotation requested: $([bool]$Apply); key mode: $keyMode"
    $r.Verification = Get-RotationVerification
    foreach ($check in $r.Verification.Checks) {
        Write-RotationLog -Path $LogPath -Action 'VERIFY_CHECK' -Detail "$($check.Check): $($check.Met); $($check.Detail)"
    }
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
    $configFiles = @(Get-ConfigFile $ahc | Sort-Object -Unique)
    $r.Items = @(Get-KeyInventory -Files $configFiles)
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

    try {
        $root = Join-Path $env:ProgramData 'IISKeyRotate'
        New-ProtectedRotationDirectory -Path $root -SysDir $sysDir
        $runs = Join-Path $root 'Runs'
        New-ProtectedRotationDirectory -Path $runs -SysDir $sysDir
        $r.Backup = Join-Path $runs ((Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N'))
        New-ProtectedRotationDirectory -Path $r.Backup -SysDir $sysDir
        $evidenceDirectory = Join-Path $r.Backup 'Evidence'
        New-ProtectedRotationDirectory -Path $evidenceDirectory -SysDir $sysDir
    } catch {
        $r.Status = 'FAILED'; $r.Detail = "cannot prepare protected backup/evidence: $($_.Exception.Message); no rotation performed"
        return $r
    }
    $newKeys = @{}
    $stopTried = $false
    $problem = $null
    $iisServices = @(Get-Service -Name 'WAS', 'W3SVC', 'AppHostSvc', 'IISADMIN', 'FTPSVC', 'W3LOGSVC', 'WMSVC' -ErrorAction SilentlyContinue |
        Where-Object { $_.Status -eq 'Running' } | ForEach-Object { $_.Name })
    try {
        $fileIndex = 0
        $configurationEvidence = @()
        foreach ($f in $configFiles) {
            $fileIndex++
            $backup = Join-Path $r.Backup ("$fileIndex-" + ($f -replace '[:\\/]', '_'))
            Copy-Item -LiteralPath $f -Destination $backup -ErrorAction Stop
            $snapshot = Save-ConfigurationEvidence -SourcePath $f -BackupPath $backup -Directory $evidenceDirectory -Index $fileIndex
            if ((Get-FileHash -LiteralPath $f -Algorithm SHA256 -ErrorAction Stop).Hash -ne $snapshot.PlaintextSHA256) {
                throw 'A web.config backup does not match its source; no keys were changed.'
            }
            $configurationEvidence += $snapshot
            $r.BackupFiles += [pscustomobject]@{ SourcePath = $f; BackupPath = $backup; SHA256 = $snapshot.PlaintextSHA256 }
            Write-RotationLog -Path $LogPath -Action 'WEB_CONFIG_BACKUP' -Detail "source: $f; backup: $backup; SHA256: $($snapshot.PlaintextSHA256)"
        }
        Write-RotationLog -Path $LogPath -Action 'IIS_STOP_REQUESTED' -Detail 'stopping IIS before original registry-key capture'
        $stopTried = $true
        $p = Start-Process -FilePath "$sysDir\iisreset.exe" -ArgumentList '/stop' -Wait -PassThru -WindowStyle Hidden
        if ($p.ExitCode -ne 0) { throw "iisreset /stop failed (exit $($p.ExitCode)); keys not changed, review before rerunning" }
        Write-RotationLog -Path $LogPath -Action 'IIS_STOPPED' -Detail 'IIS stop succeeded'
        $registryRecords = New-Object 'System.Collections.Generic.List[object]'
        foreach ($sid in @($r.Pools | ForEach-Object { $_.Sid } | Sort-Object -Unique)) {
            $null = Invoke-AutoGenKey -Sid $sid -SysDir $sysDir -Capture -Evidence $registryRecords
        }
        $registryFile = Save-RegistryEvidence -Records $registryRecords -Directory $evidenceDirectory
        $r.Evidence = Save-EvidenceManifest -Directory $evidenceDirectory -Files $configurationEvidence `
            -Records $registryRecords.ToArray() -RegistryFile $registryFile -KeyMode $keyMode
        Write-RotationLog -Path $LogPath -Action 'EVIDENCE_READY' -Detail "verified original-key evidence: $($r.Evidence); registry values: $($registryRecords.Count)"
        foreach ($f in $explicitFiles) {
            $expected = @($configurationEvidence | Where-Object { $_.SourcePath -eq $f })[0].PlaintextSHA256
            if ((Get-FileHash -LiteralPath $f -Algorithm SHA256 -ErrorAction Stop).Hash -ne $expected) {
                throw 'A configuration changed after its original snapshot; rotation stopped before overwriting that file.'
            }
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
            Write-RotationLog -Path $LogPath -Action 'CONFIG_UPDATED' -Detail "machineKey mode $keyMode applied: $f"
            foreach ($i in $r.Items) {
                if ($i.File -eq $f -and $i.Kind -eq 'explicit') {
                    $i.Detail = "machineKey written into the file: $(if ($keyMode -eq 'Remove') { 'now auto-generated' } else { 'replaced' })"
                }
            }
        }
        foreach ($pool in $r.Pools) {
            try {
                $null = Invoke-AutoGenKey -Sid $pool.Sid -SysDir $sysDir -Delete; $pool.Cleared = 'yes'
            }
            catch { $pool.Cleared = "FAILED: $($_.Exception.Message)"; $problem = 'could not clear every auto-generated key' }
            Write-RotationLog -Path $LogPath -Action 'AUTOGEN_RESULT' -Detail "pool: $($pool.Pool); cleared: $($pool.Cleared -eq 'yes')"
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
            Write-RotationLog -Path $LogPath -Action 'IIS_START_RESULT' -Detail "exit $startExit; services not running: $($down -join ', ')"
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
    if ($Res.BackupFiles.Count) {
        Write-Output 'Verified web.config backups:'
        $Res.BackupFiles | Format-Table SourcePath, BackupPath, SHA256 -AutoSize | Out-String -Width 250 | Write-Output
    }
    if ($Res.Evidence) { Write-Output "Encrypted original-key evidence manifest: $($Res.Evidence)" }
    if ($Res.LogPath) { Write-Output "Action log: $($Res.LogPath)" }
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
        $results | Select-Object ComputerName, Status, Detail, Gate, KeyMode, Backup, Evidence,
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
        if ($RotateKeys -and -not $PSCmdlet.ShouldProcess($CsvPath, 'Verify and rotate machine keys on all passing CSV targets; IIS restarts and sessions are invalidated')) { return }
        Invoke-RotationBatch -CsvPath $CsvPath -ScriptPath $PSCommandPath -Credential $Credential `
            -Authentication $Authentication -UseSSL:$UseSSL -OutputCsv $OutputCsv -Apply:$RotateKeys -KeyMode $KeyMode -Force:$Force
    } catch { Write-Error -ErrorRecord $_; if ($PSCommandPath) { exit 4 } }
    return
}

if ($PSBoundParameters.ContainsKey('Force')) { $env:Force = [string][bool]$Force }
if ($PSBoundParameters.ContainsKey('KeyMode')) { $env:KeyMode = $KeyMode }
$exitCodes = @{ DONE = 0; ALREADY_DONE = 0; FAILED = 1; BLOCKED = 2; OUT_OF_SCOPE = 3; ERROR = 4; REPORT_ONLY = 6 }
$doApply = [bool]$RotateKeys
if ($doApply -and -not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Verify and rotate IIS machine keys')) { return }
$runLog = $null
try {
    if (-not $PassThru -or $LogPath) {
        $sysDir = if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { "$env:windir\Sysnative" } else { "$env:windir\System32" }
        $runLog = Initialize-RotationLog -Path $LogPath -SysDir $sysDir
        Write-RotationLog -Path $runLog -Action 'RUN_START' -Detail "rotation explicitly requested: $doApply"
    }
    $res = Invoke-Rotation -Apply:$doApply -LogPath $runLog
    $line = Get-ResultLine $res
    Write-RotationLog -Path $runLog -Action "RESULT_$($res.Status)" -Detail $res.Detail
} catch {
    $res = $null; $line = "RESULT: ERROR | Host: $env:COMPUTERNAME | $($_.Exception.Message)"
    if ($runLog) {
        try { Write-RotationLog -Path $runLog -Action 'RESULT_ERROR' -Detail $line }
        catch { Write-Error "Could not append the error to the action log: $($_.Exception.Message)" }
    }
}
if ($PassThru) {
    if ($res) {
        $res | Add-Member -NotePropertyName ComputerName -NotePropertyValue $env:COMPUTERNAME -Force
        $res
    } else {
        [pscustomobject]@{
            ComputerName = $env:COMPUTERNAME; Status = 'ERROR'; Detail = $line
            Gate = ''; KeyMode = $KeyMode; Items = @(); Pools = @(); Backup = $null
            Evidence = $null; LogPath = $runLog; Verification = $null
        }
    }
    return
}
Show-Result $res $line
if (-not $res -and $runLog) { Write-Output "Action log: $runLog" }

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