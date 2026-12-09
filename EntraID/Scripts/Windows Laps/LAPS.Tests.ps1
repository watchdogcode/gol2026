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

foreach ($commandName in @("Get-ADServiceAccount", "Test-ADServiceAccount")) {
    if (-not (Get-Command $commandName -ErrorAction SilentlyContinue)) {
        Set-Item -Path "Function:\$commandName" -Value {
            [CmdletBinding()]
            param([string]$Identity, [string]$Server)
            throw "Unexpected AD service account call without a mock."
        }
    }
}

Describe "LAPS machine private key paths" {
    BeforeEach {
        $script:cngKeyPath = Join-Path "$env:ProgramData\Microsoft\Crypto\Keys" "test-key"
        $script:systemKeyPath = Join-Path "$env:ProgramData\Microsoft\Crypto\SystemKeys" "test-key"
        $script:cspKeyPath = Join-Path "$env:ProgramData\Microsoft\Crypto\RSA\MachineKeys" "test-key"
        Mock Test-Path { return $false }
    }

    It "resolves a CNG key in the shared machine directory" {
        Mock Test-Path { return $LiteralPath -eq $script:cngKeyPath }
        Resolve-BackupMachineKeyPath -KeyName "test-key" -KeyType CNG | Should Be $script:cngKeyPath
    }

    It "resolves a CNG key in SystemKeys when it is absent from Keys" {
        Mock Test-Path { return $LiteralPath -eq $script:systemKeyPath }
        Resolve-BackupMachineKeyPath -KeyName "test-key" -KeyType CNG | Should Be $script:systemKeyPath
        Assert-MockCalled Test-Path -Scope It -Times 1 -Exactly -ParameterFilter {
            $LiteralPath -eq $script:cngKeyPath -and $PathType -eq "Leaf"
        }
    }

    It "retains the CSP machine key location" {
        Mock Test-Path { return $LiteralPath -eq $script:cspKeyPath }
        Resolve-BackupMachineKeyPath -KeyName "test-key" -KeyType CSP | Should Be $script:cspKeyPath
    }

    It "resolves a legacy CSP key exposed through RSACng in MachineKeys" {
        Mock Test-Path { return $LiteralPath -eq $script:cspKeyPath }
        Resolve-BackupMachineKeyPath -KeyName "test-key" -KeyType CNG | Should Be $script:cspKeyPath
        Assert-MockCalled Test-Path -Scope It -Times 3 -Exactly
    }

    It "reports a missing key instead of returning a nonexistent ACL target" {
        { Resolve-BackupMachineKeyPath -KeyName "test-key" -KeyType CNG } | Should Throw "Rutas comprobadas"
        Assert-MockCalled Test-Path -Scope It -Times 3 -Exactly
    }

    It "propagates access errors rather than treating an inaccessible key as missing" {
        Mock Test-Path { throw "Access denied to key directory." }
        { Resolve-BackupMachineKeyPath -KeyName "test-key" -KeyType CNG } | Should Throw "Access denied"
    }
}

Describe "LAPS scheduled task credentials" {
    BeforeEach {
        Set-StrictMode -Version Latest
        $script:taskScriptPath = Join-Path $TestDrive "backup.ps1"
        $script:taskConfigPath = Join-Path $TestDrive "backup.json"
        Set-Content -LiteralPath $script:taskScriptPath -Value "# Test task"
        Set-Content -LiteralPath $script:taskConfigPath -Value "{}"
        Mock Assert-Administrator {}
        Mock Write-Log {}
        Mock Get-ScheduledTask {
            if ($TaskName) { return [PSCustomObject]@{ State = "Ready" } }
        }
        Mock Read-SetupValue {
            if ($Prompt -like "*Conceder*") { return "n" }
            return "s"
        }
        Mock Get-ItemProperty { return [PSCustomObject]@{ DisableDomainCreds = 0 } }
        Mock Read-Host { ConvertTo-SecureString "Test-only-password" -AsPlainText -Force }
        Mock Register-ScheduledTask {}
        Mock Start-ScheduledTask { throw "Must not run a backup during registration tests." }
        Mock Get-ADServiceAccount {
            return [PSCustomObject]@{ DistinguishedName = "CN=gmsa-laps,CN=Managed Service Accounts,DC=contoso,DC=com" }
        }
        Mock Test-ADServiceAccount { return $true }
    }

    It "tests a gMSA by distinguished name without requesting or storing a password" {
        Mock Get-ItemProperty { throw "gMSA must not require stored user credentials." }
        New-BackupScheduledTask -ScriptPath $script:taskScriptPath -ConfigurationPath $script:taskConfigPath -RunAs 'CONTOSO\gmsa-laps$' | Should Be $true
        Assert-MockCalled Get-ADServiceAccount -Scope It -Times 1 -Exactly -ParameterFilter {
            $Identity -eq 'gmsa-laps$' -and $Server -eq "CONTOSO"
        }
        Assert-MockCalled Test-ADServiceAccount -Scope It -Times 1 -Exactly -ParameterFilter {
            $Identity -eq "CN=gmsa-laps,CN=Managed Service Accounts,DC=contoso,DC=com"
        }
        Assert-MockCalled Read-Host -Scope It -Times 0 -Exactly
        Assert-MockCalled Register-ScheduledTask -Scope It -Times 1 -Exactly -ParameterFilter {
            -not $Password -and $InputObject.Principal.UserId -eq 'CONTOSO\gmsa-laps$' -and
            $InputObject.Principal.LogonType -eq "Password"
        }
    }

    It "stops before registration when the gMSA is not usable by the host" {
        Mock Test-ADServiceAccount { return $false }
        {
            New-BackupScheduledTask -ScriptPath $script:taskScriptPath -ConfigurationPath $script:taskConfigPath -RunAs 'CONTOSO\gmsa-laps$'
        } | Should Throw "El host no puede usar"
        Assert-MockCalled Register-ScheduledTask -Scope It -Times 0 -Exactly
    }

    It "adds account and host guidance to native gMSA validation failures" {
        Mock Test-ADServiceAccount { throw "Object reference not set to an instance of an object." }
        {
            New-BackupScheduledTask -ScriptPath $script:taskScriptPath -ConfigurationPath $script:taskConfigPath -RunAs 'CONTOSO\gmsa-laps$'
        } | Should Throw "Error original: Object reference not set"
        Assert-MockCalled Register-ScheduledTask -Scope It -Times 0 -Exactly
    }

    It "rejects a missing managed account identity before local validation" {
        Mock Get-ADServiceAccount { return $null }
        {
            New-BackupScheduledTask -ScriptPath $script:taskScriptPath -ConfigurationPath $script:taskConfigPath -RunAs 'CONTOSO\gmsa-laps$'
        } | Should Throw "DistinguishedName"
        Assert-MockCalled Test-ADServiceAccount -Scope It -Times 0 -Exactly
        Assert-MockCalled Register-ScheduledTask -Scope It -Times 0 -Exactly
    }

    It "rejects credential storage restrictions before prompting or registering" {
        Mock Get-ItemProperty { return [PSCustomObject]@{ DisableDomainCreds = 1 } }
        {
            New-BackupScheduledTask -ScriptPath $script:taskScriptPath -ConfigurationPath $script:taskConfigPath -RunAs "CONTOSO\svc-laps"
        } | Should Throw "DisableDomainCreds=1"
        Assert-MockCalled Read-Host -Scope It -Times 0 -Exactly
        Assert-MockCalled Register-ScheduledTask -Scope It -Times 0 -Exactly
    }

    It "passes domain credentials explicitly and keeps network-capable logon" {
        New-BackupScheduledTask -ScriptPath $script:taskScriptPath -ConfigurationPath $script:taskConfigPath -RunAs "CONTOSO\svc-laps" | Should Be $true
        Assert-MockCalled Register-ScheduledTask -Scope It -Times 1 -Exactly -ParameterFilter {
            $User -eq "CONTOSO\svc-laps" -and $Password -eq "Test-only-password" -and
            $InputObject.Principal.LogonType -eq "Password"
        }
        Assert-MockCalled Start-ScheduledTask -Scope It -Times 0 -Exactly
    }

    It "allows an absent DisableDomainCreds value" {
        Mock Get-ItemProperty { return [PSCustomObject]@{} }
        New-BackupScheduledTask -ScriptPath $script:taskScriptPath -ConfigurationPath $script:taskConfigPath -RunAs "CONTOSO\svc-laps" | Should Be $true
        Assert-MockCalled Register-ScheduledTask -Scope It -Times 1 -Exactly
    }

    It "preserves registration failures and logs the stage with actionable guidance" {
        Mock Register-ScheduledTask { throw "A specified logon session does not exist." }
        {
            New-BackupScheduledTask -ScriptPath $script:taskScriptPath -ConfigurationPath $script:taskConfigPath -RunAs "CONTOSO\svc-laps"
        } | Should Throw "A specified logon session does not exist"
        Assert-MockCalled Write-Log -Scope It -Times 1 -Exactly -ParameterFilter {
            $Level -eq "ERROR" -and $Message -like "*fase 'registro'*"
        }
        Assert-MockCalled Write-Log -Scope It -Times 1 -Exactly -ParameterFilter {
            $Level -eq "ERROR" -and $Message -like "*0x80070520*DisableDomainCreds*"
        }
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
