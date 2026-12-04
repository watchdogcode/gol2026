$scriptPath = Join-Path $PSScriptRoot "LAPS.ps1"
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) { throw ($parseErrors | Out-String) }
foreach ($definition in $ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst]
}, $false)) {
    Invoke-Expression $definition.Extent.Text
}
$originalInitializeModules = ${function:Initialize-BackupModules}

foreach ($command in $ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.CommandAst] -and
    $node.GetCommandName() -like "*-Az*"
}, $true)) {
    Set-Item -Path "Function:\$($command.GetCommandName())" -Value {
        $script:azureCalls++
        throw "Unexpected Azure call during local setup."
    }
}

Describe "LAPS local setup" {
    BeforeEach {
        Set-StrictMode -Version Latest
        $script:ConfigureAzureResources = $false
        $script:CreateSelfSignedCertificate = $false
        $script:ConfigFile = Join-Path $TestDrive "config.json"
        $script:azureCalls = 0
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot "laps-backup-config.example.json") -Destination $ConfigFile
        Mock Assert-Administrator {}
        Mock Initialize-BackupModules {}
        Mock Write-Log {}
        Mock Write-Host {}
        Mock Resolve-CertificateFromStore {
            New-Object System.Security.Cryptography.X509Certificates.X509Certificate2
        }
        Mock Test-ADPermissions { throw "Installer must not read LAPS." }
        Mock New-BackupScheduledTask { return $true }
        Mock Read-SetupValue { return "n" }
    }

    It "uses existing JSON without Azure calls, AD validation or config rewrites" {
        $before = [IO.File]::ReadAllText($ConfigFile)
        Invoke-Setup
        $script:azureCalls | Should Be 0
        [IO.File]::ReadAllText($ConfigFile) | Should Be $before
        Assert-MockCalled Resolve-CertificateFromStore -Scope It -Times 1 -Exactly -ParameterFilter {
            $StoreLocation -eq "Cert:\LocalMachine\My" -and
            $Thumbprint -eq "0123456789ABCDEF0123456789ABCDEF01234567"
        }
        Assert-MockCalled Initialize-BackupModules -Scope It -Times 1 -Exactly -ParameterFilter {
            $Setup -and -not $ConfigureAzureResources
        }
        Assert-MockCalled Test-ADPermissions -Scope It -Times 0 -Exactly
    }

    It "uses task settings from JSON and preserves resource identifiers" {
        $before = Get-Config $ConfigFile
        Mock Read-SetupValue {
            if ($Prompt -like "*Configurar la tarea*") { return "s" }
            if ($Prompt -like "*Ejecutar la tarea una vez*") { return "n" }
            return $DefaultValue
        }
        Invoke-Setup
        $after = Get-Config $ConfigFile
        $after.AppId | Should Be $before.AppId
        $after.KeyVaultName | Should Be $before.KeyVaultName
        $after.AuthMethod | Should Be $before.AuthMethod
        $script:azureCalls | Should Be 0
        Assert-MockCalled New-BackupScheduledTask -Scope It -Times 1 -Exactly -ParameterFilter {
            $TaskName -eq "LAPS-Backup" -and $TaskPath -eq "\" -and
            $RunTime -eq "03:00" -and $RunAs -eq "CONTOSO\svc-laps" -and
            $null -ne $Certificate -and -not $RunNowAfterCreate
        }
    }

    It "supports managed identity without certificate properties" {
        $config = Get-Config $ConfigFile
        $config.AuthMethod = "ManagedIdentity"
        foreach ($name in @("TenantId", "AppId", "CertThumbprint", "CertStoreLocation")) {
            $config.PSObject.Properties.Remove($name)
        }
        $config | ConvertTo-Json | Set-Content -LiteralPath $ConfigFile
        Mock Read-SetupValue {
            if ($Prompt -like "*Configurar la tarea*") { return "s" }
            if ($Prompt -like "*Ejecutar la tarea una vez*") { return "n" }
            return $DefaultValue
        }
        Invoke-Setup
        (Get-Config $ConfigFile).AuthMethod | Should Be "ManagedIdentity"
        $script:azureCalls | Should Be 0
        Assert-MockCalled Resolve-CertificateFromStore -Scope It -Times 0 -Exactly
        Assert-MockCalled New-BackupScheduledTask -Scope It -Times 1 -Exactly -ParameterFilter {
            $null -eq $Certificate
        }
    }

    It "rejects incomplete certificate configuration before installing modules" {
        $config = Get-Config $ConfigFile
        $config.PSObject.Properties.Remove("AppId")
        $config | ConvertTo-Json | Set-Content -LiteralPath $ConfigFile
        { Invoke-Setup } | Should Throw "AppId"
        Assert-MockCalled Initialize-BackupModules -Scope It -Times 0 -Exactly
        $script:azureCalls | Should Be 0
    }

    It "reports missing local certificates without provisioning a replacement" {
        Mock Resolve-CertificateFromStore { throw "Local certificate missing." }
        { Invoke-Setup } | Should Throw "Local certificate missing"
        Assert-MockCalled New-BackupScheduledTask -Scope It -Times 0 -Exactly
        $script:azureCalls | Should Be 0
    }

    It "requires explicit provisioning to create a certificate" {
        $script:CreateSelfSignedCertificate = $true
        { Invoke-Setup } | Should Throw "ConfigureAzureResources"
        $script:azureCalls | Should Be 0
    }

    It "retains interactive Azure provisioning only when explicitly selected" {
        $script:ConfigureAzureResources = $true
        Mock Read-SetupValue {
            if ($Prompt -like "*Tenant ID*") { return "22222222-2222-2222-2222-222222222222" }
            return "s"
        }
        { Invoke-Setup } | Should Throw "Unexpected Azure call"
        $script:azureCalls | Should Be 1
        Assert-MockCalled Initialize-BackupModules -Scope It -Times 1 -Exactly -ParameterFilter {
            $Setup -and $ConfigureAzureResources
        }
    }

    It "does not require Az.Resources for local setup" {
        $script:importedModules = @()
        & {
            function Get-Module {
                param([string]$Name, [switch]$ListAvailable)
                if ($Name -eq "Az.Resources") { throw "Local setup must not require Az.Resources." }
                [PSCustomObject]@{ ModuleBase = "$env:ProgramFiles\WindowsPowerShell\Modules\Test" }
            }
            function Import-Module {
                param([string]$Name, [string]$ErrorAction)
                $script:importedModules += $Name
            }
            & $originalInitializeModules -Setup
        }
        ($script:importedModules -join ",") | Should Be "ActiveDirectory,Az.Accounts,Az.KeyVault"
    }
}
