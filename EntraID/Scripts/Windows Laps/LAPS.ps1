#Requires -Version 5.1

<#
.SYNOPSIS
    Respaldo de contraseñas Legacy LAPS y Windows LAPS sin cifrado desde AD hacia Azure Key Vault.

.DESCRIPTION
    Este script tiene dos modos de operación:
      1. SETUP    : Por defecto, usa un JSON existente para configurar localmente la tarea,
                    sin iniciar sesión, consultar ni modificar recursos de Azure.
                    Requiere recursos y credenciales preparados previamente.
                    Con ConfigureAzureResources, ejecuta el asistente de aprovisionamiento
                    como administrador en el servidor de respaldo. Solicita tenant, suscripción, OU, variante LAPS y prefijo
                    de secretos. Confirma la creación o reutilización de Resource Group,
                    Key Vault con RBAC, App Registration, Service Principal, certificado
                    y asignación del rol Key Vault Secrets Officer.
                    Guarda los datos en JSON y ofrece crear o actualizar una tarea diaria
                    con una cuenta de servicio AD normal o gMSA. La prueba opcional de la
                    tarea ejecuta un respaldo real con esa identidad.
      2. BACKUP   : Ejecución no interactiva con la configuración guardada. Consulta equipos
                    habilitados en la OU y crea una versión del secreto por contraseña
                    respaldada, incluso si no cambió desde la ejecución anterior.
                    Usa certificado o identidad administrada; no instala dependencias.

    Setup puede repetirse con el mismo ConfigFile para usar sus valores como referencia.
    Cancelar no revierte recursos creados ni permisos asignados en pasos anteriores.
    Windows LAPS cifrado (msLAPS-EncryptedPassword) no está soportado.

.PARAMETER Mode
    Obligatorio. "Setup" configura localmente usando el JSON existente.
    "Backup" ejecuta el respaldo sin solicitar datos al usuario.

.PARAMETER ConfigureAzureResources
    Solo Setup. Habilita explícitamente el asistente original de aprovisionamiento,
    con inicio de sesión interactivo y consultas o cambios en Azure y Entra ID.
    Sin este switch, Setup no comprueba recursos, credenciales ni roles en Azure.

.PARAMETER ConfigFile
    Ruta al JSON existente que Setup local y Backup leen. El aprovisionamiento puede
    crearlo; Setup local solo actualiza los datos de la tarea cuando se configura.
    Por defecto se utiliza
    laps-backup-config.json junto a LAPS.ps1, no en el directorio de trabajo actual.
    La carpeta de destino debe existir. Use la misma ruta al instalar y respaldar;
    Setup también la incluye en la acción de la tarea programada.

.PARAMETER CreateSelfSignedCertificate
    Solo Setup con ConfigureAzureResources. Selecciona la creación de un certificado RSA autofirmado, no exportable,
    con vigencia de dos años en Cert:\LocalMachine\My. El asistente sigue siendo interactivo.
    Si se omite, pregunta si desea crear uno o usar un certificado existente con clave privada.

.PARAMETER CertificateSubject
    Solo Setup con ConfigureAzureResources. Valor inicial ofrecido al crear un certificado, tanto desde el asistente
    como mediante CreateSelfSignedCertificate. Por defecto: CN=LAPS-Backup-SP.

.PARAMETER CertificateStoreLocation
    Solo Setup con ConfigureAzureResources. Almacén donde se busca o crea el certificado;
    Setup local utiliza el almacén indicado en el JSON.
    Por defecto: Cert:\LocalMachine\My. Es obligatorio usar este almacén al crear
    un certificado o configurar la tarea para compartir la clave con la cuenta de servicio.
    Backup utiliza el CertStoreLocation guardado, no este parámetro.

.EXAMPLE
    .\LAPS.ps1 -Mode Setup

    Configura la tarea como administrador usando el JSON existente junto al script,
    sin iniciar sesión en Azure ni validar permisos con la cuenta del instalador.

.EXAMPLE
    .\LAPS.ps1 -Mode Setup -ConfigFile "C:\LAPS\laps-backup-config.json"

    Configura localmente usando los recursos y la identidad indicados en el JSON.
    El archivo debe existir y contener los datos de recursos ya preparados.

.EXAMPLE
    .\LAPS.ps1 -Mode Setup -ConfigureAzureResources

    Inicia el asistente de aprovisionamiento con autenticación interactiva en Azure.

.EXAMPLE
    .\LAPS.ps1 -Mode Setup -ConfigureAzureResources -CreateSelfSignedCertificate -CertificateSubject "CN=LAPS-Backup-Produccion"

    Selecciona un certificado nuevo y ofrece ese Subject. Solicita autorización para
    agregarlo a la aplicación elegida sin eliminar sus credenciales existentes.

.EXAMPLE
    .\LAPS.ps1 -Mode Setup -ConfigureAzureResources -CertificateStoreLocation "Cert:\LocalMachine\My"

    Para reutilizar un certificado local, seleccione "e" en el asistente y proporcione
    su thumbprint. Debe estar vigente, tener clave privada y ser accesible por la tarea.
    Para reutilizar una aplicación, proporcione su Application (client) ID cuando se solicite.

.EXAMPLE
    .\LAPS.ps1 -Mode Backup

    Ejecuta un respaldo con el JSON situado junto al script. La cuenta actual necesita
    lectura LAPS en AD, acceso local a los archivos y autorización en Key Vault.

.EXAMPLE
    powershell.exe -NonInteractive -NoProfile -File "C:\LAPS\LAPS.ps1" -Mode Backup -ConfigFile "C:\LAPS\laps-backup-config.json"

    Ejecuta el respaldo con rutas explícitas, como la acción de la tarea programada.
    No ejecuta Setup ni solicita credenciales interactivamente.

.NOTES
    Entorno y dependencias:
    - Windows PowerShell 5.1 o superior en Windows; la tarea utiliza powershell.exe de Windows.
    - ActiveDirectory (RSAT) debe estar instalado previamente.
    - Backup y Setup necesitan Az.Accounts y Az.KeyVault.
      Solo Setup con ConfigureAzureResources necesita además Az.Resources.
      Setup ofrece instalar módulos Az faltantes con Scope AllUsers para Windows PowerShell.
    - El tenant, la suscripción, la OU, la cuenta AD y la carpeta de la tarea deben existir.
      Solo con ConfigureAzureResources el instalador debe poder administrar los recursos seleccionados, las credenciales
      de la aplicación y las asignaciones RBAC. Un Key Vault existente debe usar RBAC;
      Setup no convierte sus políticas de acceso ni configura su auditoría o red.

    Variantes LAPS:
    - Legacy (predeterminada): ms-Mcs-AdmPwd y ms-Mcs-AdmPwdExpirationTime.
    - Windows sin cifrado: msLAPS-Password (JSON) y msLAPS-PasswordExpirationTime.
    - Solo se consulta la variante seleccionada. No se descifra msLAPS-EncryptedPassword.

    Identidades y tarea:
    - La cuenta AD de la tarea lee LAPS; el Service Principal con certificado accede a Azure.
      Setup no crea cuentas AD ni delega lectura LAPS o derechos de inicio de sesión por lotes.
    - Cuenta normal: solicita contraseña y la entrega al Programador de tareas.
      gMSA (DOMINIO\cuenta$): valida su disponibilidad en el host sin solicitar contraseña.
      No se usa S4U; la tarea requiere autenticación de red.
    - Setup solicita nombre, carpeta existente, horario y cuenta de la tarea.
      Nombre sugerido: LAPS-Backup; carpeta: \; horario: 03:00. No presupone una cuenta AD.
      Actualizar una tarea existente reemplaza su definición con la del respaldo.
    - La tarea usa privilegios limitados. Se puede autorizar acceso local a los archivos
      y la clave privada; los permisos de AD y las políticas de dominio se administran aparte.
    - Backup también admite AuthMethod="ManagedIdentity" con identidad de sistema en una VM Azure
      autorizada en el vault. Se configura manualmente en JSON, no desde el asistente.
      AuthMethod="ServicePrincipal" conserva compatibilidad con el secreto heredado
      LapsBackupSPSecret mediante SecretManagement; Setup no configura ese mecanismo.

    Archivos y resultados:
    - El JSON guarda identificadores y opciones, no contraseñas ni claves privadas.
      El log laps-backup.log siempre se escribe junto al script.
    - Si AD informa una fecha de expiración LAPS, el secreto recibe esa fecha más un día.
    - Se omiten valores vacíos o JSON LAPS inválido. La ejecución falla si hay escrituras
      fallidas o no se respalda ninguna contraseña; guardar configuración no demuestra
      que la cuenta real de la tarea pueda completar el respaldo.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Setup", "Backup")]
    [string]$Mode,

    [Parameter(Mandatory = $false)]
    [string]$ConfigFile = "$PSScriptRoot\laps-backup-config.json",

    [Parameter(Mandatory = $false)]
    [switch]$CreateSelfSignedCertificate,

    [Parameter(Mandatory = $false)]
    [string]$CertificateSubject = "CN=LAPS-Backup-SP",

    [Parameter(Mandatory = $false)]
    [string]$CertificateStoreLocation = "Cert:\LocalMachine\My",

    [switch]$ConfigureAzureResources
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ─────────────────────────────────────────────────────────────────────────────
#  FUNCIONES AUXILIARES
# ─────────────────────────────────────────────────────────────────────────────

function Write-Log {
    param(
        [string]$Message,
        [ValidateSet("INFO", "WARN", "ERROR", "SUCCESS")]
        [string]$Level = "INFO"
    )
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logLine   = "[$timestamp] [$Level] $Message"

    $color = switch ($Level) {
        "INFO"    { "Cyan"    }
        "WARN"    { "Yellow"  }
        "ERROR"   { "Red"     }
        "SUCCESS" { "Green"   }
    }
    Write-Host $logLine -ForegroundColor $color

    # Escribir también en archivo de log
    $logPath = "$PSScriptRoot\laps-backup.log"
    Add-Content -Path $logPath -Value $logLine -Encoding UTF8
}

function Invoke-WithRetry {
    param(
        [scriptblock]$Operation,
        [string]$OperationName,
        [int]$MaxAttempts = 4
    )

    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        try {
            return & $Operation
        } catch {
            if ($attempt -eq $MaxAttempts) {
                throw
            }
            $delay = [Math]::Pow(2, $attempt)
            Write-Log "$OperationName falló en intento $attempt. Reintentando en $delay segundos. Error: $($_.Exception.Message)" -Level WARN
            Start-Sleep -Seconds $delay
        }
    }
}

function Get-Config {
    param([string]$Path)

    if (-not (Test-Path $Path)) {
        throw "Archivo de configuración no encontrado: $Path`nPrepare el JSON con los datos de los recursos existentes usando laps-backup-config.example.json. Para aprovisionar recursos con una cuenta autorizada, ejecute .\LAPS.ps1 -Mode Setup -ConfigureAzureResources."
    }

    $config = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    foreach ($name in @("SubscriptionId", "KeyVaultName", "AuthMethod", "ADSearchBase", "LapsAttribute", "SecretNamePrefix")) {
        if ($config.PSObject.Properties.Match($name).Count -eq 0 -or
            [string]::IsNullOrWhiteSpace([string]$config.$name)) {
            throw "Configuración incompleta: falta '$name' en '$Path'."
        }
    }
    if ($config.LapsAttribute -notin @("ms-Mcs-AdmPwd", "msLAPS-Password")) {
        throw "LapsAttribute no soportado: '$($config.LapsAttribute)'. Use ms-Mcs-AdmPwd (Legacy) o msLAPS-Password (sin cifrado)."
    }
    return $config
}

function Read-SetupValue {
    param([string]$Prompt, [string]$DefaultValue, [string[]]$AllowedValues = @())

    $label = if ([string]::IsNullOrWhiteSpace($DefaultValue)) { $Prompt } else { "$Prompt [$DefaultValue]" }
    while ($true) {
        $value = Read-Host $label
        if ([string]::IsNullOrWhiteSpace($value)) {
            $value = $DefaultValue
        }
        if ([string]::IsNullOrWhiteSpace($value)) {
            Write-Log "Debe proporcionar: $Prompt." -Level WARN
            continue
        }
        $value = $value.Trim()
        if ($AllowedValues.Count -gt 0 -and $value -notin $AllowedValues) {
            Write-Log "Respuesta inválida. Opciones permitidas: $($AllowedValues -join ', ')." -Level WARN
            continue
        }
        return $value
    }
}

function Initialize-BackupModules {
    param([switch]$Setup, [switch]$ConfigureAzureResources)

    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
        throw "Instale RSAT Active Directory antes de continuar. En Windows Server: Install-WindowsFeature RSAT-AD-PowerShell."
    }
    Import-Module ActiveDirectory -ErrorAction Stop
    $requiredModules = @("Az.Accounts", "Az.KeyVault")
    if ($ConfigureAzureResources) { $requiredModules += "Az.Resources" }
    foreach ($moduleName in $requiredModules) {
        $availableModules = @(Get-Module -ListAvailable -Name $moduleName)
        if ($Setup) {
            $machineModuleRoot = "$env:ProgramFiles\WindowsPowerShell\Modules\"
            $availableModules = @($availableModules | Where-Object {
                $_.ModuleBase.StartsWith($machineModuleRoot, [StringComparison]::OrdinalIgnoreCase)
            })
        }
        if ($availableModules.Count -eq 0) {
            if (-not $Setup) {
                throw "Falta '$moduleName' para la cuenta actual. Ejecute Setup e instálelo con Scope AllUsers."
            }
            $install = Read-SetupValue -Prompt "Falta '$moduleName' en la ubicación compartida de Windows PowerShell. ¿Instalar desde PSGallery para todos los usuarios? (s/n)" -DefaultValue "n" -AllowedValues @("s", "n")
            if ($install -eq "n") {
                throw "Instalación cancelada. Instale '$moduleName' para todos los usuarios antes de continuar."
            }
            Install-Module -Name $moduleName -Repository PSGallery -Scope AllUsers -ErrorAction Stop
        }
        Import-Module $moduleName -ErrorAction Stop
    }
}

function Get-LapsExpirationAttribute {
    param(
        [ValidateSet("ms-Mcs-AdmPwd", "msLAPS-Password")]
        [string]$LapsAttribute
    )
    if ($LapsAttribute -eq "ms-Mcs-AdmPwd") { return "ms-Mcs-AdmPwdExpirationTime" }
    return "msLAPS-PasswordExpirationTime"
}

function Assert-Administrator {
    $isAdmin = ([Security.Principal.WindowsPrincipal] `
        [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(`
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        throw "Ejecute Setup desde Windows PowerShell como Administrador."
    }
}

function Save-Config {
    param(
        [PSCustomObject]$Config,
        [string]$Path
    )
    $Config | ConvertTo-Json -Depth 5 | Set-Content -Path $Path -Encoding UTF8
    Write-Log "Configuración guardada en: $Path" -Level SUCCESS
}

function Convert-ToKeyVaultTagValue {
    param(
        [AllowNull()]
        [string]$Value,
        [int]$MaxLength = 256
    )

    if ([string]::IsNullOrWhiteSpace($Value)) {
        return "Unknown"
    }

    # Key Vault tags deben ser compactos y sin saltos de línea.
    $normalized = ($Value -replace '[\r\n\t]+', ' ').Trim()
    if ($normalized.Length -gt $MaxLength) {
        return $normalized.Substring(0, $MaxLength)
    }

    return $normalized
}

function Resolve-CertificateFromStore {
    param(
        [Parameter(Mandatory = $true)]
        [string]$StoreLocation,
        [Parameter(Mandatory = $true)]
        [string]$Thumbprint
    )

    $certPath = Join-Path -Path $StoreLocation -ChildPath $Thumbprint
    $cert = Get-Item -Path $certPath -ErrorAction SilentlyContinue
    if (-not $cert) {
        throw "No se encontró el certificado en '$certPath'."
    }
    if (-not $cert.HasPrivateKey) {
        throw "El certificado '$certPath' no tiene clave privada. Use un certificado con clave privada."
    }
    if ($cert.NotBefore -gt (Get-Date) -or $cert.NotAfter -le (Get-Date)) {
        throw "El certificado '$certPath' está vencido o aún no es válido."
    }

    return $cert
}

function Resolve-BackupMachineKeyPath {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$KeyName,
        [Parameter(Mandatory = $true)]
        [ValidateSet("CNG", "CSP")]
        [string]$KeyType
    )

    $directories = if ($KeyType -eq "CNG") {
        # RSACng también puede exponer claves CSP mediante la compatibilidad CNG.
        @("$env:ProgramData\Microsoft\Crypto\Keys", "$env:ProgramData\Microsoft\Crypto\SystemKeys",
            "$env:ProgramData\Microsoft\Crypto\RSA\MachineKeys")
    } else {
        @("$env:ProgramData\Microsoft\Crypto\RSA\MachineKeys")
    }
    $candidates = @($directories | ForEach-Object { Join-Path -Path $_ -ChildPath $KeyName })
    foreach ($path in $candidates) {
        if (Test-Path -LiteralPath $path -PathType Leaf -ErrorAction Stop) {
            return $path
        }
    }
    throw "No se encontró el archivo de la clave privada $KeyType. Rutas comprobadas: $($candidates -join '; '). Compruebe el proveedor y la instalación de la clave en este servidor. Para claves TPM/HSM, configure el acceso con las herramientas del proveedor; no cree un archivo vacío ni omita este permiso."
}

function Grant-BackupTaskAccess {
    param(
        [string]$RunAs,
        [string]$ScriptPath,
        [string]$ConfigurationPath,
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    $account = New-Object System.Security.Principal.NTAccount($RunAs)
    $sid = $account.Translate([System.Security.Principal.SecurityIdentifier])
    $files = @{
        $ScriptPath = "ReadAndExecute"
        $ConfigurationPath = "Read"
        "$PSScriptRoot\laps-backup.log" = "Modify"
    }
    if ($Certificate) {
        $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
        try {
            if ($rsa -is [System.Security.Cryptography.RSACng]) {
                if ($rsa.Key.IsEphemeral -or -not $rsa.Key.IsMachineKey) {
                    throw "La clave privada CNG no es una clave persistente de equipo. Tener el certificado en LocalMachine\My no garantiza que su clave sea de equipo. Importe el PFX en Cert:\LocalMachine\My con almacenamiento de clave de equipo y repita Setup."
                }
                $keyPath = Resolve-BackupMachineKeyPath -KeyName $rsa.Key.UniqueName -KeyType CNG
            } elseif ($rsa -is [System.Security.Cryptography.RSACryptoServiceProvider]) {
                if (-not $rsa.CspKeyContainerInfo.MachineKeyStore) {
                    throw "La clave privada CSP pertenece a un usuario, no al equipo. Importe el PFX en Cert:\LocalMachine\My con almacenamiento de clave de equipo y repita Setup."
                }
                $keyPath = Resolve-BackupMachineKeyPath -KeyName $rsa.CspKeyContainerInfo.UniqueKeyContainerName -KeyType CSP
            } else {
                throw "Proveedor de clave no soportado para ACL automática. Configure manualmente la lectura de la clave privada."
            }
            $files[$keyPath] = "Read"
        } finally {
            if ($rsa) { $rsa.Dispose() }
        }
    }
    foreach ($path in $files.Keys) {
        $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, $files[$path], "Allow")
        $acl.AddAccessRule($rule)
        Set-Acl -LiteralPath $path -AclObject $acl -ErrorAction Stop
    }
    Write-Log "Acceso local preparado para '$RunAs'; no se modificaron permisos de AD ni derechos de inicio de sesión." -Level SUCCESS
}

function New-BackupScheduledTask {
    <#
    .SYNOPSIS
        Crea o actualiza, previa confirmación, la tarea diaria de respaldo LAPS.
    .DESCRIPTION
        Solicita contraseña para una cuenta AD normal o valida una gMSA instalada en el host.
        Usa inicio de sesión de red, privilegios limitados y rutas explícitas al script y JSON.
        La actualización reemplaza la definición de la tarea seleccionada.
    .PARAMETER ScriptPath
        Ruta al script existente; se convierte en ruta absoluta para la acción de la tarea.
    .PARAMETER ConfigurationPath
        Ruta al JSON existente; se pasa a la acción como -ConfigFile.
    .PARAMETER RunTime
        Hora de ejecución (HH:mm). Por defecto: 03:00 (3 AM)
    .PARAMETER RunAs
        DOMINIO\cuenta o DOMINIO\gMSA$. El asistente solicita esta identidad explícitamente.
        Esta función conserva SYSTEM como valor predeterminado para llamadas anteriores;
        su acceso a AD depende de los permisos de la cuenta de equipo del servidor.
    .PARAMETER TaskName
        Nombre de la tarea nueva o existente que se desea actualizar.
    .PARAMETER TaskPath
        Carpeta existente del Programador de tareas. Por defecto: \.
    .PARAMETER Certificate
        Certificado local cuya clave privada puede autorizarse para la cuenta de la tarea.
        La concesión opcional de ACL requiere una clave RSA local compatible.
    .PARAMETER RunNowAfterCreate
        Ejecuta un respaldo real con la cuenta de la tarea y espera hasta diez minutos
        para comprobar su resultado. No es una simulación ni una prueba de solo lectura.
    #>
    param(
        [string]$ScriptPath = $PSCommandPath,
        [string]$ConfigurationPath = $ConfigFile,
        [string]$TaskName = "LAPS-Backup",
        [string]$TaskPath = "\",
        [string]$RunTime    = "03:00",
        [string]$RunAs      = "SYSTEM",
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
        [switch]$RunNowAfterCreate
    )

    foreach ($path in @($ScriptPath, $ConfigurationPath)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Archivo no encontrado: $path"
        }
    }
    $ScriptPath = (Resolve-Path -LiteralPath $ScriptPath).ProviderPath
    $ConfigurationPath = (Resolve-Path -LiteralPath $ConfigurationPath).ProviderPath

    if ($RunTime -notmatch '^([01]\d|2[0-3]):[0-5]\d$') {
        throw "Formato de hora inválido. Use HH:mm (ej: 03:00)"
    }

    Assert-Administrator

    if ($TaskName -match '[\\/*?:<>|"]' -or [string]::IsNullOrWhiteSpace($TaskName)) {
        throw "Nombre de tarea inválido: '$TaskName'."
    }
    if (-not $TaskPath.StartsWith("\") -or -not $TaskPath.EndsWith("\")) {
        throw "La carpeta de la tarea debe comenzar y terminar con \ (por ejemplo \ o \Respaldos\)."
    }
    $existingTask = Get-ScheduledTask -TaskPath $taskPath -ErrorAction Stop |
        Where-Object { $_.TaskName -eq $taskName }
    if ($existingTask) {
        if ($existingTask.State -eq "Running") {
            throw "La tarea '$taskName' está ejecutándose. Espere a que termine antes de actualizarla."
        }
        if ((Read-SetupValue -Prompt "La tarea '$taskPath$taskName' ya existe. ¿Reutilizarla actualizando su acción, horario y cuenta? (s/n)" -DefaultValue "s" -AllowedValues @("s", "n")) -eq "n") {
            throw "No se modificó la tarea existente."
        }
    } elseif ((Read-SetupValue -Prompt "La tarea '$taskPath$taskName' no existe. ¿Crearla? (s/n)" -DefaultValue "s" -AllowedValues @("s", "n")) -eq "n") {
        throw "Creación de tarea cancelada."
    }

    # Las rutas explícitas permiten usar un JSON fuera de la carpeta del script.
    $action = New-ScheduledTaskAction `
        -Execute      "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
        -Argument     "-NonInteractive -NoProfile -WindowStyle Hidden -File `"$ScriptPath`" -Mode Backup -ConfigFile `"$ConfigurationPath`"" `
        -WorkingDirectory (Split-Path -Parent $ScriptPath)

    # Trigger: diariamente a la hora especificada
    $trigger = New-ScheduledTaskTrigger `
        -Daily `
        -At $RunTime

    # Configuración de la tarea
    $settings = New-ScheduledTaskSettingsSet `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 30) `
        -RestartCount 3 `
        -RestartInterval (New-TimeSpan -Minutes 5) `
        -RunOnlyIfNetworkAvailable `
        -StartWhenAvailable `
        -MultipleInstances IgnoreNew

    # Descripción y principal
    $normalizedRunAs = $RunAs.Trim().ToUpperInvariant()
    $serviceAccounts = @(
        "SYSTEM",
        "NT AUTHORITY\SYSTEM",
        "LOCALSERVICE",
        "NT AUTHORITY\LOCAL SERVICE",
        "NETWORKSERVICE",
        "NT AUTHORITY\NETWORK SERVICE"
    )
    $credential = $null
    $RunAs = $RunAs.Trim()
    if ($serviceAccounts -contains $normalizedRunAs) {
        $logonType = "ServiceAccount"
        Write-Log "La cuenta integrada usará su identidad de red (SYSTEM usa la cuenta de equipo del servidor)." -Level WARN
    } else {
        if ($RunAs -notmatch '^[^\\]+\\[^\\]+$') {
            throw "Use DOMINIO\cuenta para una cuenta de servicio AD o DOMINIO\gMSA$."
        }
        $logonType = "Password"
        if ($RunAs.EndsWith('$')) {
            $domain, $samAccountName = $RunAs -split '\\', 2
            $managedAccount = Get-ADServiceAccount -Identity $samAccountName -Server $domain -ErrorAction Stop
            if (-not $managedAccount -or [string]::IsNullOrWhiteSpace($managedAccount.DistinguishedName)) {
                throw "No se pudo resolver el DistinguishedName de la cuenta administrada '$RunAs' en '$domain'."
            }
            Write-Log "Validando disponibilidad local de la cuenta administrada '$RunAs'..." -Level INFO
            try {
                $managedAccountReady = Test-ADServiceAccount -Identity $managedAccount.DistinguishedName -ErrorAction Stop
            } catch {
                throw "Test-ADServiceAccount falló para '$RunAs' en '$env:COMPUTERNAME'. Compruebe la autorización del host en PrincipalsAllowedToRetrieveManagedPassword, la instalación local con Install-ADServiceAccount y la conectividad AD. Error original: $($_.Exception.Message)"
            }
            if (-not $managedAccountReady) {
                throw "El host no puede usar '$RunAs'. Configure PrincipalsAllowedToRetrieveManagedPassword e Install-ADServiceAccount antes de continuar."
            }
        } else {
            $lsaPolicy = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction Stop
            if ($lsaPolicy.PSObject.Properties.Match("DisableDomainCreds").Count -gt 0 -and $lsaPolicy.DisableDomainCreds -eq 1) {
                throw "DisableDomainCreds=1 impide almacenar las credenciales de '$RunAs' para la tarea. Solicite al administrador revisar la GPO 'Network access: Do not allow storage of passwords and credentials for network authentication', o use una gMSA autorizada en este host. El script no cambia esta política ni usa S4U, porque el respaldo necesita acceso de red a AD."
            }
            $password = Read-Host "Contraseña de $RunAs (solo se entrega al Programador de tareas; no se guarda en JSON ni log)" -AsSecureString
            $credential = New-Object System.Management.Automation.PSCredential($RunAs, $password)
        }
    }

    $principal = New-ScheduledTaskPrincipal `
        -UserID    $RunAs `
        -RunLevel  "Limited" `
        -LogonType $logonType

    Write-Log "La cuenta necesita 'Iniciar sesión como trabajo por lotes', lectura LAPS en AD y acceso a los módulos AllUsers." -Level INFO
    if ((Read-SetupValue -Prompt "¿Conceder a '$RunAs' lectura del script/configuración/clave privada y escritura del log? (s/n)" -DefaultValue "n" -AllowedValues @("s", "n")) -eq "s") {
        Grant-BackupTaskAccess -RunAs $RunAs -ScriptPath $ScriptPath -ConfigurationPath $ConfigurationPath -Certificate $Certificate
    } else {
        Write-Log "Configure esos permisos manualmente, incluyendo el recorrido de carpetas. La creación de la tarea no confirma acceso a AD ni al certificado." -Level WARN
    }

    $description = @"
Respaldo automático de contraseñas Windows LAPS desde Active Directory
hacia Azure Key Vault. Configurado por LAPS.ps1 -Mode Setup.
Ejecutarse como: $RunAs
Hora: $RunTime
"@

    # Registrar la definición nueva o reemplazar la existente tras la confirmación.
    $taskPhase = "registro"
    try {
        $definition = New-ScheduledTask -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description $description
        $registerParams = @{
            TaskName = $taskName
            TaskPath = $taskPath
            InputObject = $definition
            Force = $true
            ErrorAction = "Stop"
        }
        try {
            if ($credential) {
                $registerParams.User = $RunAs
                $registerParams.Password = $credential.GetNetworkCredential().Password
            }
            Write-Log "Registrando tarea '$taskPath$taskName' con cuenta '$RunAs' y LogonType=$logonType..." -Level INFO
            Register-ScheduledTask @registerParams | Out-Null
        } finally {
            $registerParams.Remove("Password")
            $credential = $null
            $password = $null
        }

        Write-Log "Tarea programada '$taskName' creada exitosamente." -Level SUCCESS
        Write-Log "  Ejecución: Diaria a las $RunTime" -Level INFO
        Write-Log "  Cuenta: $RunAs" -Level INFO
        Write-Log "  LogonType: $logonType" -Level INFO
        Write-Log "  Script: $ScriptPath" -Level INFO

        # La existencia de la tarea no demuestra acceso a AD ni a Azure.
        $taskPhase = "verificación de la tarea registrada"
        $createdTask = Get-ScheduledTask -TaskName $taskName -TaskPath $taskPath -ErrorAction Stop
        Write-Log "Tarea verificada: $($createdTask.State)" -Level SUCCESS

        if ($RunNowAfterCreate) {
            $taskPhase = "ejecución de prueba"
            Write-Log "Ejecutando la tarea una vez para validar permisos con la cuenta '$RunAs'..." -Level INFO
            $previousRun = (Get-ScheduledTaskInfo -TaskName $taskName -TaskPath $taskPath -ErrorAction Stop).LastRunTime
            Start-ScheduledTask -TaskName $taskName -TaskPath $taskPath -ErrorAction Stop

            $timeoutAt = (Get-Date).AddMinutes(10)
            do {
                Start-Sleep -Seconds 2
                $createdTask = Get-ScheduledTask -TaskName $taskName -TaskPath $taskPath -ErrorAction Stop
                $taskInfo = Get-ScheduledTaskInfo -TaskName $taskName -TaskPath $taskPath -ErrorAction Stop
                $completed = $taskInfo.LastRunTime -gt $previousRun -and $createdTask.State -notin @("Running", "Queued")
            } while (-not $completed -and (Get-Date) -lt $timeoutAt)

            if (-not $completed) {
                throw "No se confirmó la finalización de la tarea en 10 minutos. Revise su estado y el log."
            }
            if ($taskInfo.LastTaskResult -ne 0) {
                throw "La prueba con '$RunAs' falló. LastTaskResult=$($taskInfo.LastTaskResult). Revise laps-backup.log y el historial de la tarea."
            }
            Write-Log "Validación inicial completada con '$RunAs'. LastTaskResult=0." -Level SUCCESS
        }

        return $true

    } catch {
        Write-Log "ERROR en fase '$taskPhase' de la tarea '$taskPath$taskName' con cuenta '$RunAs': $_" -Level ERROR
        if ($logonType -eq "Password" -and -not $RunAs.EndsWith('$')) {
            Write-Log "Si aparece 'A specified logon session does not exist' (0x80070520 / 1312), revise DisableDomainCreds y la GPO efectiva de almacenamiento de credenciales. Compruebe también usuario/contraseña, estado de la cuenta, conectividad con el dominio y el derecho 'Iniciar sesión como trabajo por lotes' sin una GPO de denegación. Consulte el registro Microsoft-Windows-TaskScheduler/Operational. No use S4U: impediría el acceso de red requerido a AD." -Level ERROR
        }
        throw
    }
}

function Test-ADPermissions {
    <#
    .SYNOPSIS
        Comprueba si la cuenta actual puede leer una contraseña LAPS en una muestra de AD.
    .DESCRIPTION
        Consulta hasta 20 equipos habilitados con el atributo seleccionado presente.
        Devuelve false si no confirma lectura; un valor vacío no distingue entre falta
        de permisos y falta de datos. No valida por sí sola la identidad de la tarea.
    .PARAMETER SearchBase
        OU base para la búsqueda de prueba
    .PARAMETER LapsAttribute
        Atributo a verificar (ms-Mcs-AdmPwd o msLAPS-Password)
    #>
    param(
        [string]$SearchBase,
        [string]$LapsAttribute = "ms-Mcs-AdmPwd"
    )

    Write-Log "Verificando permisos en Active Directory..." -Level INFO

    if (-not (Get-Module ActiveDirectory -ListAvailable)) {
        throw "El módulo ActiveDirectory no está disponible. Instale RSAT (Remote Server Administration Tools)."
    }

    Import-Module ActiveDirectory -ErrorAction Stop

    try {
        $testComputers = @(Get-ADComputer `
            -SearchBase $SearchBase `
            -LDAPFilter "(&($LapsAttribute=*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))" `
            -Properties $LapsAttribute `
            -ResultSetSize 20 `
            -ErrorAction Stop)

        foreach ($testComputer in $testComputers) {
            $computerName = $testComputer.Name
            $lapsValue    = $testComputer.($LapsAttribute)

            if (-not [string]::IsNullOrEmpty($lapsValue)) {
                Write-Log "✓ Permiso verificado: Se puede leer '$LapsAttribute' de $computerName" -Level SUCCESS
                return $true
            }
        }
        Write-Log "No se confirmó lectura de '$LapsAttribute' con la cuenta actual: sin valores visibles en la muestra. Puede faltar permiso, configuración LAPS o equipos habilitados." -Level WARN
        return $false

    } catch {
        Write-Log "No se pudo verificar lectura LAPS en AD (permisos, esquema o conectividad): $_" -Level ERROR
        return $false
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  MODO SETUP — Instalación interactiva o reconfiguración del respaldo
# ─────────────────────────────────────────────────────────────────────────────

function Invoke-Setup {
    Write-Log "=== MODO SETUP: Configuración inicial ===" -Level INFO
    Assert-Administrator
    if (-not $ConfigureAzureResources) {
        if ($CreateSelfSignedCertificate) {
            throw "Crear o registrar certificados requiere -ConfigureAzureResources. Para Setup local use el certificado indicado en el JSON."
        }
        $config = Get-Config -Path $ConfigFile
        $cert = $null
        if ($config.AuthMethod -in @("ServicePrincipalCertificate", "ServicePrincipal")) {
            foreach ($name in @("TenantId", "AppId", "CertThumbprint", "CertStoreLocation")) {
                if ($config.PSObject.Properties.Match($name).Count -eq 0 -or
                    [string]::IsNullOrWhiteSpace([string]$config.$name)) {
                    throw "Setup local requiere '$name' en '$ConfigFile' para usar un certificado existente."
                }
            }
            $cert = Resolve-CertificateFromStore -StoreLocation $config.CertStoreLocation -Thumbprint $config.CertThumbprint
        } elseif ($config.AuthMethod -ne "ManagedIdentity") {
            throw "AuthMethod no soportado por Setup local: '$($config.AuthMethod)'. Use ServicePrincipalCertificate o ManagedIdentity."
        }
        if ($config.SecretNamePrefix -notmatch '^[a-zA-Z0-9-]+$') {
            throw "El prefijo de secretos solo puede contener letras, números y guiones."
        }
        Initialize-BackupModules -Setup
        Write-Log "Usando recursos existentes del JSON. No se inicia sesión ni se consultan o modifican recursos, certificados de aplicación o roles en Azure." -Level INFO
        Write-Log "No se validan permisos de Azure ni lectura LAPS con el instalador. Compruebe el respaldo con la cuenta real de la tarea." -Level WARN
        Complete-BackupSetup -Config $config -Certificate $cert
        return
    }

    Write-Log "Instalación guiada: dependencias, Azure, AD, recursos, certificado, permisos, configuración y tarea programada. Use Ctrl+C para cancelar." -Level INFO
    Write-Log "Los cambios se aplican paso a paso. Cancelar no elimina recursos creados o permisos asignados en pasos anteriores." -Level WARN

    # ── 1. Comprobar dependencias y ofrecer valores de la configuración previa ──
    Initialize-BackupModules -Setup -ConfigureAzureResources

    $defaults = @{
        SubscriptionId = ""
        TenantId = ""
        ResourceGroup = ""
        Location = "eastus"
        KeyVaultName = ""
        AppId = ""
        ADSearchBase = ""
        LapsAttribute = "ms-Mcs-AdmPwd"
        SecretNamePrefix = "LAPS-"
        CertThumbprint = ""
        TaskRunAs = ""
        TaskRunTime = "03:00"
        TaskName = "LAPS-Backup"
        TaskPath = "\"
    }
    if (Test-Path -LiteralPath $ConfigFile) {
        if ((Read-SetupValue -Prompt "Ya existe configuración. ¿Usarla como valores iniciales? (s/n)" -DefaultValue "s" -AllowedValues @("s", "n")) -eq "n") {
            throw "Configuración existente conservada. Use -ConfigFile con otra ruta para una instalación independiente."
        }
        $previousConfig = Get-Config -Path $ConfigFile
        foreach ($name in @($defaults.Keys)) {
            if ($previousConfig.PSObject.Properties.Match($name).Count -gt 0) {
                $defaults[$name] = [string]$previousConfig.$name
            }
        }
    }

    # ── 2. Autenticación interactiva en Azure ───────────────────────────────
    # Se usa -UseDeviceAuthentication para compatibilidad con servidores sin ventana gráfica.
    # Al ejecutar, se mostrará un código y una URL; ábralos en cualquier navegador.
    $tenantId = Read-SetupValue -Prompt "Tenant ID de Entra existente" -DefaultValue $defaults.TenantId
    Write-Log "Iniciando sesión en Azure (device code) en el tenant '$tenantId'..." -Level INFO
    Write-Host ""
    Write-Host "  Abra un navegador en https://microsoft.com/devicelogin e ingrese el código que se muestra." -ForegroundColor Cyan
    Write-Host ""
    Connect-AzAccount -Tenant $tenantId -UseDeviceAuthentication -Scope Process | Out-Null

    $subscriptions = Get-AzSubscription
    Write-Host "`nSuscripciones disponibles:" -ForegroundColor White
    $subscriptions | Format-Table Name, Id, State -AutoSize

    $subId = Read-SetupValue -Prompt "ID de la suscripción a usar" -DefaultValue $defaults.SubscriptionId
    Set-AzContext -SubscriptionId $subId | Out-Null
    $azureContext = Get-AzContext
    if ($azureContext.Tenant.Id -ne $tenantId) {
        throw "La suscripción seleccionada no pertenece al tenant solicitado. Revise Tenant ID y Subscription ID."
    }
    Write-Log "Suscripción seleccionada: $subId" -Level INFO

    # ── 3. Solicitar recursos, ámbito AD, variante LAPS y prefijo de secretos ──
    Write-Host ""
    $rgName = Read-SetupValue -Prompt "Resource Group (existente o nuevo)" -DefaultValue $defaults.ResourceGroup
    $location = Read-SetupValue -Prompt "Región para recursos nuevos" -DefaultValue $defaults.Location
    $kvName = Read-SetupValue -Prompt "Key Vault (existente o nuevo)" -DefaultValue $defaults.KeyVaultName
    $adSearchBase = Read-SetupValue -Prompt "OU base de AD (ej: OU=Computers,DC=contoso,DC=com)" -DefaultValue $defaults.ADSearchBase
    $lapsAttribute = Read-SetupValue -Prompt "Atributo LAPS: ms-Mcs-AdmPwd (Legacy) o msLAPS-Password (Windows sin cifrado)" `
        -DefaultValue $defaults.LapsAttribute -AllowedValues @("ms-Mcs-AdmPwd", "msLAPS-Password")
    $expirationAttribute = Get-LapsExpirationAttribute -LapsAttribute $lapsAttribute
    $secretNamePrefix = Read-SetupValue -Prompt "Prefijo de los secretos en Key Vault" -DefaultValue $defaults.SecretNamePrefix
    if ($secretNamePrefix -notmatch '^[a-zA-Z0-9-]+$') {
        throw "El prefijo de secretos solo puede contener letras, números y guiones."
    }
    Write-Log "La OU y la cuenta de servicio AD deben existir y tener permisos LAPS delegados; no se crearán ni modificarán automáticamente." -Level INFO
    Get-ADComputer -SearchBase $adSearchBase -Filter { Enabled -eq $true } `
        -Properties @($lapsAttribute, $expirationAttribute) -ResultSetSize 1 -ErrorAction Stop | Out-Null

    # ── 4. Confirmar creación o reutilización del Resource Group ────────────
    if (-not (Get-AzResourceGroup -ErrorAction Stop | Where-Object { $_.ResourceGroupName -eq $rgName })) {
        if ((Read-SetupValue -Prompt "Resource Group '$rgName' no encontrado. ¿Crearlo en '$location'? (s/n)" -DefaultValue "n" -AllowedValues @("s", "n")) -eq "n") {
            throw "Creación de Resource Group cancelada. Compruebe el nombre y la suscripción si esperaba uno existente."
        }
        Write-Log "Creando Resource Group '$rgName' en '$location'..." -Level INFO
        New-AzResourceGroup -Name $rgName -Location $location | Out-Null
        Write-Log "Resource Group creado." -Level SUCCESS
    } else {
        if ((Read-SetupValue -Prompt "Resource Group '$rgName' ya existe. ¿Reutilizarlo? (s/n)" -DefaultValue "s" -AllowedValues @("s", "n")) -eq "n") {
            throw "No se modificó el Resource Group. Repita Setup con otro nombre."
        }
        Write-Log "Reutilizando Resource Group '$rgName'." -Level INFO
    }

    # ── 5. Confirmar creación o reutilización de un Key Vault con RBAC ──────
    $existingVault = Get-AzKeyVault -ResourceGroupName $rgName -ErrorAction Stop |
        Where-Object { $_.VaultName -eq $kvName }
    if ($existingVault) {
        if ((Read-SetupValue -Prompt "Key Vault '$kvName' encontrado. ¿Reutilizarlo? (s/n)" -DefaultValue "s" -AllowedValues @("s", "n")) -eq "n") {
            throw "No se modificó el Key Vault. Vuelva a ejecutar Setup con otro nombre."
        }
        $kv = Get-AzKeyVault -VaultName $kvName -ResourceGroupName $rgName -ErrorAction Stop
        if (-not $kv.EnableRbacAuthorization) {
            throw "El Key Vault existente no usa RBAC. No se cambiarán sus políticas de acceso. Seleccione uno con RBAC o cree uno nuevo."
        }
        Write-Log "Reutilizando Key Vault '$kvName'. No se cambia su configuración." -Level SUCCESS
    } else {
        if ((Read-SetupValue -Prompt "Key Vault no encontrado en '$rgName'. ¿Crearlo con protección contra purga y retención de 90 días? (s/n)" -DefaultValue "n" -AllowedValues @("s", "n")) -eq "n") {
            throw "Creación de Key Vault cancelada."
        }
        $location = Read-SetupValue -Prompt "Región del nuevo Key Vault" -DefaultValue $location
        $kvParams = @{
            Name = $kvName
            ResourceGroupName = $rgName
            Location = $location
            SoftDeleteRetentionInDays = 90
            EnablePurgeProtection = $true
            ErrorAction = "Stop"
        }
        $newVaultCommand = Get-Command New-AzKeyVault -ErrorAction Stop
        if ($newVaultCommand.Parameters.ContainsKey("DisableRbacAuthorization")) {
            $kvParams.DisableRbacAuthorization = $false
        } elseif ($newVaultCommand.Parameters.ContainsKey("EnableRbacAuthorization")) {
            $kvParams.EnableRbacAuthorization = $true
        } else {
            throw "Actualice Az.KeyVault: esta versión no permite configurar RBAC explícitamente."
        }
        $kv = New-AzKeyVault @kvParams
        if (-not $kv.EnableRbacAuthorization) {
            throw "No se confirmó RBAC en el Key Vault creado. Revise el recurso antes de continuar."
        }
    }

    Write-Log "Key Vault seleccionado: $($kv.VaultUri). Verifique conectividad y reglas de red desde este servidor." -Level INFO

    # ── 6. Recordar la configuración externa de diagnóstico y auditoría ─────
    Write-Log "Nota: Configure Azure Diagnostics en el Key Vault desde el portal para auditoría completa." -Level WARN

    # ── 7. Seleccionar aplicación, Service Principal y credencial de certificado ──
    $appDefault = if ([string]::IsNullOrWhiteSpace($defaults.AppId)) { "n" } else { "s" }
    $useExistingApp = Read-SetupValue -Prompt "¿Reutilizar un App Registration existente? (s/n)" -DefaultValue $appDefault -AllowedValues @("s", "n")
    if ($useExistingApp -match '^(?i)s$') {
        $existingAppId = Read-SetupValue -Prompt "Application (client) ID existente" -DefaultValue $defaults.AppId
        $app = Get-AzADApplication -ApplicationId $existingAppId -ErrorAction Stop
        if (-not $app) {
            throw "No se encontró la aplicación '$existingAppId' en el tenant actual. Compruebe ID y permisos de lectura."
        }
    } elseif ($useExistingApp -match '^(?i)n$') {
        $appName = Read-SetupValue -Prompt "Nombre del nuevo App Registration" -DefaultValue "laps-backup-sp"
        $matchingApps = @(Get-AzADApplication -DisplayName $appName -ErrorAction Stop)
        if ($matchingApps.Count -gt 0) {
            $matchingApps | Format-Table DisplayName, AppId -AutoSize | Out-Host
            $existingAppId = Read-SetupValue -Prompt "Ya existen aplicaciones con ese nombre. Indique el client ID a reutilizar"
            $app = $matchingApps | Where-Object { $_.AppId -eq $existingAppId } | Select-Object -First 1
            if (-not $app) { throw "El ID indicado no corresponde a las aplicaciones mostradas." }
        } else {
            if ((Read-SetupValue -Prompt "App Registration '$appName' no encontrado. ¿Crearlo? (s/n)" -DefaultValue "n" -AllowedValues @("s", "n")) -eq "n") {
                throw "Creación de App Registration cancelada."
            }
            $app = New-AzADApplication -DisplayName $appName -ErrorAction Stop
        }
    } else {
        throw "Respuesta inválida. Indique s o n."
    }
    $appName = $app.DisplayName
    if ((Read-SetupValue -Prompt "¿Utilizar la aplicación '$appName' con client ID '$($app.AppId)' en el tenant '$tenantId'? (s/n)" -DefaultValue "s" -AllowedValues @("s", "n")) -eq "n") {
        throw "Selección de App Registration cancelada."
    }
    Write-Log "App Registration seleccionada: '$appName'. AppId: $($app.AppId)" -Level INFO
    $sp = Get-AzADServicePrincipal -ApplicationId $app.AppId -ErrorAction Stop
    if (-not $sp) {
        if ((Read-SetupValue -Prompt "No existe Service Principal local para esta aplicación. ¿Crearlo en el tenant '$tenantId'? (s/n)" -DefaultValue "n" -AllowedValues @("s", "n")) -eq "n") {
            throw "Creación de Service Principal cancelada."
        }
        $sp = New-AzADServicePrincipal -ApplicationId $app.AppId -ErrorAction Stop
    } elseif ((Read-SetupValue -Prompt "Service Principal '$($sp.Id)' encontrado. ¿Reutilizarlo? (s/n)" -DefaultValue "s" -AllowedValues @("s", "n")) -eq "n") {
        throw "Selección de Service Principal cancelada."
    }

    $cert = $null
    $certStoreLocationToUse = $CertificateStoreLocation
    if ([string]::IsNullOrWhiteSpace($certStoreLocationToUse)) {
        $certStoreLocationToUse = "Cert:\LocalMachine\My"
    }

    $createCertificate = [bool]$CreateSelfSignedCertificate
    if (-not $createCertificate) {
        $certificateChoice = Read-SetupValue -Prompt "Certificado: existente (e) o crear autofirmado (c)" -DefaultValue "e" -AllowedValues @("e", "c")
        $createCertificate = $certificateChoice -eq "c"
    }
    if ($createCertificate) {
        $subjectDefault = if ([string]::IsNullOrWhiteSpace($CertificateSubject)) { "CN=$appName-LAPS-Backup" } else { $CertificateSubject }
        $certSubjectToUse = Read-SetupValue -Prompt "Subject del nuevo certificado (CN=nombre)" -DefaultValue $subjectDefault
        Write-Log "Creando certificado autofirmado en '$certStoreLocationToUse'..." -Level INFO
        if ($certStoreLocationToUse -ne "Cert:\LocalMachine\My") {
            throw "Para la tarea de servicio, cree el certificado en Cert:\LocalMachine\My."
        }
        $cert = New-SelfSignedCertificate `
            -Subject $certSubjectToUse `
            -CertStoreLocation $certStoreLocationToUse `
            -KeyExportPolicy NonExportable `
            -KeySpec Signature `
            -HashAlgorithm "SHA256" `
            -NotAfter (Get-Date).AddYears(2) `
            -FriendlyName "LAPS Backup SP - $appName"
    } else {
        $existingThumbprint = Read-SetupValue -Prompt "Thumbprint del certificado existente con clave privada" -DefaultValue $defaults.CertThumbprint
        $cert = Resolve-CertificateFromStore -StoreLocation $certStoreLocationToUse -Thumbprint $existingThumbprint
    }

    $certHash = [System.Convert]::ToBase64String($cert.GetCertHash())
    $existingCredentials = @(Get-AzADAppCredential -ApplicationId $app.AppId -ErrorAction Stop)
    $matchingCredential = @($existingCredentials | Where-Object {
        $_.PSObject.Properties.Match("CustomKeyIdentifier").Count -gt 0 -and
        $(if ($_.CustomKeyIdentifier -is [byte[]]) { [Convert]::ToBase64String($_.CustomKeyIdentifier) } else { [string]$_.CustomKeyIdentifier }) -eq $certHash -and
        $_.EndDateTime -gt (Get-Date) -and $_.StartDateTime -le (Get-Date)
    })
    if ($matchingCredential.Count -eq 0) {
        if ((Read-SetupValue -Prompt "¿Agregar el certificado a '$appName' sin eliminar credenciales existentes? (s/n)" -DefaultValue "n" -AllowedValues @("s", "n")) -eq "n") {
            throw "Registro de certificado cancelado. No se puede confirmar autenticación con este certificado."
        }
        New-AzADAppCredential -ApplicationId $app.AppId -CertValue ([System.Convert]::ToBase64String($cert.RawData)) `
            -StartDate $cert.NotBefore -EndDate $cert.NotAfter -ErrorAction Stop | Out-Null
    } else {
        if ((Read-SetupValue -Prompt "El certificado ya está registrado en la aplicación. ¿Reutilizar esa credencial? (s/n)" -DefaultValue "s" -AllowedValues @("s", "n")) -eq "n") {
            throw "Reutilización de credencial cancelada."
        }
        Write-Log "El certificado ya está registrado y vigente; se reutiliza." -Level INFO
    }

    Write-Log "App Registration configurada. AppId: $($app.AppId)" -Level SUCCESS
    Write-Log "Certificado registrado en Entra ID para la App Registration." -Level SUCCESS
    Write-Log "  Subject: $($cert.Subject)" -Level INFO
    Write-Log "  Thumbprint: $($cert.Thumbprint)" -Level INFO
    Write-Log "  Store: $certStoreLocationToUse" -Level INFO

    # ── 8. Confirmar creación o reutilización de la asignación RBAC ─────────
    Write-Log "Asignando rol 'Key Vault Secrets Officer' al Service Principal..." -Level INFO
    $kvResourceId = $kv.ResourceId

    $role = Get-AzRoleAssignment -ObjectId $sp.Id -Scope $kvResourceId -RoleDefinitionName "Key Vault Secrets Officer" -ErrorAction Stop
    if (-not $role) {
        if ((Read-SetupValue -Prompt "No existe el rol 'Key Vault Secrets Officer' para este Service Principal en el vault. ¿Crear la asignación RBAC? (s/n)" -DefaultValue "n" -AllowedValues @("s", "n")) -eq "n") {
            throw "Asignación RBAC cancelada. El respaldo requiere permisos de escritura en el vault."
        }
        Invoke-WithRetry -OperationName "Asignación RBAC al Service Principal" -Operation {
            New-AzRoleAssignment -ObjectId $sp.Id -RoleDefinitionName "Key Vault Secrets Officer" `
                -Scope $kvResourceId -ErrorAction Stop | Out-Null
        }
    } else {
        if ((Read-SetupValue -Prompt "La asignación RBAC ya existe. ¿Reutilizarla? (s/n)" -DefaultValue "s" -AllowedValues @("s", "n")) -eq "n") {
            throw "Reutilización de asignación RBAC cancelada."
        }
        Write-Log "La asignación RBAC ya existe; se reutiliza." -Level INFO
    }

    Write-Log "Rol asignado correctamente." -Level SUCCESS

    # ── 9. Confirmar escritura del JSON sin contraseñas ni claves privadas ──
    $config = [PSCustomObject]@{
        SubscriptionId    = $subId
        ResourceGroup     = $rgName
        Location          = $kv.Location
        KeyVaultName      = $kvName
        KeyVaultUri       = $kv.VaultUri
        TenantId          = $azureContext.Tenant.Id
        AppId             = $app.AppId
        AppObjectId       = $app.Id
        ServicePrincipalObjectId = $sp.Id
        AuthMethod        = "ServicePrincipalCertificate"  # ManagedIdentity requiere configuración manual y autorización en el vault.
        CertThumbprint    = $cert.Thumbprint
        CertStoreLocation = $certStoreLocationToUse
        ADSearchBase      = $adSearchBase
        LapsAttribute     = $lapsAttribute
        SecretNamePrefix  = $secretNamePrefix
        TaskRunAs         = $defaults.TaskRunAs
        TaskRunTime       = $defaults.TaskRunTime
        TaskName          = $defaults.TaskName
        TaskPath          = $defaults.TaskPath
        CreatedAt         = (Get-Date -Format "o")
    }

    $configAction = if (Test-Path -LiteralPath $ConfigFile) { "actualizar el archivo existente" } else { "crear el archivo" }
    if ((Read-SetupValue -Prompt "¿Guardar estos datos y $configAction '$ConfigFile'? (s/n)" -DefaultValue "s" -AllowedValues @("s", "n")) -eq "n") {
        throw "No se guardó la configuración. Los recursos creados o autorizados en pasos anteriores no se eliminan automáticamente."
    }
    Save-Config -Config $config -Path $ConfigFile

    # ── 10. Comprobar una muestra de lectura LAPS con la cuenta del instalador ──
    Write-Log "Verificando permisos en Active Directory..." -Level INFO
    $adPermissionsOk = Test-ADPermissions -SearchBase $config.ADSearchBase -LapsAttribute $config.LapsAttribute
    if (-not $adPermissionsOk) {
        Write-Log "Lectura LAPS no confirmada con el instalador. Valide con la cuenta de servicio real antes de considerar operativo el respaldo." -Level WARN
    }

    Complete-BackupSetup -Config $config -Certificate $cert
}

function Complete-BackupSetup {
    param(
        [PSCustomObject]$Config,
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    $taskDefaults = @{
        TaskName = "LAPS-Backup"
        TaskPath = "\"
        TaskRunTime = "03:00"
        TaskRunAs = ""
    }
    foreach ($name in @($taskDefaults.Keys)) {
        if ($config.PSObject.Properties.Match($name).Count -eq 0) {
            $config | Add-Member -NotePropertyName $name -NotePropertyValue $taskDefaults[$name]
        }
    }

    # ── 11. Ofrecer creación/actualización de la tarea y un respaldo de prueba ──
    Write-Host ""
    $createTask = Read-SetupValue -Prompt "¿Configurar la tarea programada (nueva o existente)? (s/n)" -DefaultValue "s" -AllowedValues @("s", "n")

    if ($createTask -eq "s" -or $createTask -eq "S") {
        $taskName = Read-SetupValue -Prompt "Nombre de la tarea programada (existente o nueva)" -DefaultValue $config.TaskName
        $taskPath = Read-SetupValue -Prompt "Carpeta existente en el Programador (ej: \ o \Respaldos\)" -DefaultValue $config.TaskPath
        $runTime = Read-SetupValue -Prompt "Hora de ejecución (HH:mm)" -DefaultValue $config.TaskRunTime
        $runAsUser = Read-SetupValue -Prompt 'Cuenta de servicio AD (DOMINIO\cuenta o DOMINIO\gMSA$; SYSTEM solo si tiene permisos AD)' -DefaultValue $config.TaskRunAs
        if ($Certificate -and $config.CertStoreLocation -ne "Cert:\LocalMachine\My") {
            throw "La tarea requiere el certificado en Cert:\LocalMachine\My para compartirlo con la cuenta de servicio. Importe allí un PFX y repita Setup."
        }

        $runNow = Read-SetupValue -Prompt "¿Ejecutar la tarea una vez ahora para validar permisos con la cuenta '$runAsUser'? (s/n)" -DefaultValue "n" -AllowedValues @("s", "n")
        $runNowAfterCreate = $runNow -match '^(?i)s$'

        $config.TaskRunAs = $runAsUser
        $config.TaskRunTime = $runTime
        $config.TaskName = $taskName
        $config.TaskPath = $taskPath
        Save-Config -Config $config -Path $ConfigFile
        New-BackupScheduledTask -ScriptPath $PSCommandPath -ConfigurationPath $ConfigFile -RunTime $runTime `
            -TaskName $taskName -TaskPath $taskPath -RunAs $runAsUser -Certificate $Certificate -RunNowAfterCreate:$runNowAfterCreate | Out-Null
    }

    # ── 12. Instrucciones post-setup ────────────────────────────────────────
    Write-Host ""
    Write-Log "=== CONFIGURACIÓN LOCAL LISTA (operatividad sujeta a prueba con la cuenta de servicio) ===" -Level SUCCESS
    $taskInstructions = if (-not ($createTask -match '^(?i)s$')) {
@"
   Como Administrador:

   Vuelva a ejecutar el asistente con el mismo JSON:
     powershell.exe -NoProfile -File "$PSCommandPath" -Mode Setup -ConfigFile "$ConfigFile"
   Seleccione configurar la tarea e indique su nombre, carpeta existente, horario y cuenta AD.
   Use DOMINIO\cuenta o DOMINIO\gMSA$. Se solicita contraseña solo para cuentas normales.
   Setup local usa el JSON sin consultar ni modificar recursos de Azure.
   No configure S4U ("No almacenar contraseña"): la tarea necesita autenticarse en AD por red.
"@
    } else {
@"
   ✓ Tarea programada creada o actualizada. Verifique en Programador de tareas:
     Biblioteca del Programador de tareas → $($config.TaskPath)$($config.TaskName)
   La definición anterior, si existía, se reemplazó con la configuración del respaldo.
   La prueba opcional del asistente ejecuta un respaldo real con la cuenta de la tarea.
"@
    }

    $azureInstructions = if ($config.AuthMethod -eq "ManagedIdentity") {
        "    Identidad administrada de sistema de la VM autorizada en el Key Vault $($config.KeyVaultName). No requiere certificado."
    } else {
@"
    Service Principal autorizado para escribir secretos en el Key Vault $($config.KeyVaultName).
    Certificado vigente con clave privada, asociado previamente a la App Registration:
      Client ID: $($config.AppId)
      Tenant ID: $($config.TenantId)
      Thumbprint: $($config.CertThumbprint)
      Store: $($config.CertStoreLocation)
    La cuenta del backup necesita acceso a la clave privada.
"@
    }
    $postSetupMessage = @"

PERMISOS NECESARIOS EN LA CUENTA QUE EJECUTA LA TAREA:
─────────────────────────────────────────────────────

La cuenta de servicio AD que ejecuta el script necesita:

[1] ACTIVE DIRECTORY:
    ✓ Lectura de la contraseña y su fecha de expiración para la variante seleccionada:
      - ms-Mcs-AdmPwd (Legacy LAPS)
      - msLAPS-Password (Windows LAPS sin cifrado)
      Atributo de contraseña configurado: $($config.LapsAttribute)
    
    Delegue lectura de contraseñas a un grupo que contenga la cuenta de servicio:
      Legacy LAPS (módulo AdmPwd.PS):
        Set-AdmPwdReadPasswordPermission -OrgUnit "$($config.ADSearchBase)" -AllowedPrincipals "DOMINIO\GrupoLapsBackup"
      Windows LAPS (módulo LAPS, atributo sin cifrado):
        Set-LapsADReadPasswordPermission -Identity "$($config.ADSearchBase)" -AllowedPrincipals "DOMINIO\GrupoLapsBackup"
    No basta con asumir que "Lectura de propiedades" permite leer un atributo confidencial.
    Estos comandos son instrucciones: Setup no modifica las ACL de Active Directory.

[2] AZURE:
$azureInstructions
    Setup local no comprueba estos requisitos en Azure.

[3] SISTEMA LOCAL:
    ✓ Lectura del script/configuración y escritura del archivo de log
    ✓ Derecho "Iniciar sesión como trabajo por lotes" (sin denegación por GPO)
    ✓ ActiveDirectory (RSAT), Az.Accounts y Az.KeyVault disponibles para esa cuenta
      Az.Resources solo se requiere con -ConfigureAzureResources
    ✓ Solo el instalador requiere administrador; la tarea se ejecuta con privilegios limitados
    ✓ gMSA: host autorizado para recuperar su contraseña, cuenta instalada
      con Install-ADServiceAccount y Test-ADServiceAccount satisfactorio
    ✓ Cuenta normal: actualice la tarea cuando cambie su contraseña
      La contraseña se entrega al Programador de tareas; no se guarda en el JSON

PRÓXIMOS PASOS:
───────────────
1. Verifique autenticación por certificado en el servidor de respaldo:

    El script usa automáticamente:
    - AuthMethod: $($config.AuthMethod)

    Ejecute Setup en el servidor que ejecutará la tarea.
    Los certificados creados por Setup no son exportables.
    Su vigencia es de dos años; planifique su renovación y actualización en la aplicación.
    En otro servidor, cree un certificado local nuevo y agréguelo a la misma App Registration.
    Para un certificado existente exportable, use un PFX protegido por contraseña.

    Opción alternativa (identidad administrada de sistema en una VM Azure):
   ─────────────────────────────────────────
   Si el servidor está en Azure:
   - Habilite la identidad administrada de sistema de la VM
   - Otorgue el rol "Key Vault Secrets Officer" a la identidad
   - Edite $($ConfigFile): cambie AuthMethod a "ManagedIdentity"
   - El certificado de SP no será necesario para Backup
   - Setup local conserva AuthMethod; el aprovisionamiento configura certificado

2. Verifique permisos en Active Directory:
   Setup local no consulta contraseñas con el instalador. Verifique con la identidad real:
   - El usuario/cuenta tiene acceso de lectura a $($config.ADSearchBase)
   - Puede leer el atributo '$($config.LapsAttribute)'

3. Tarea programada:
"@ + $taskInstructions + @"

4. Prueba de funcionamiento:
   Ejecute manualmente desde el servidor de respaldo:
   
   powershell.exe -NonInteractive -NoProfile -File "$PSCommandPath" -Mode Backup -ConfigFile "$ConfigFile"
   Este comando usa la cuenta que lo ejecuta. Para probar la identidad real de la tarea,
   iníciela desde el Programador de tareas y revise LastTaskResult y el log.
   
   Verifique los resultados:
   - Archivo de log: $PSScriptRoot\laps-backup.log
   - Secrets en Azure: az keyvault secret list --vault-name $($config.KeyVaultName)
     El comando az requiere Azure CLI y una sesión autorizada; no muestra las contraseñas.
   - El respaldo falla si hay escrituras fallidas o no se guarda ninguna contraseña
   - Cada escritura crea una versión del secreto, aunque la contraseña no haya cambiado

5. Configuración avanzada:
   - Edite $($ConfigFile) para cambiar:
     * ADSearchBase: OU base de la consulta
     * LapsAttribute: variante de contraseña LAPS que se lee de AD
     * SecretNamePrefix: prefijo de los secretos en Key Vault
     * AuthMethod: ServicePrincipalCertificate o ManagedIdentity
     * CertThumbprint y CertStoreLocation: certificado usado por Backup
   - Ejemplos de reconfiguración con el mismo JSON:
     Crear un certificado nuevo:
       powershell.exe -NoProfile -File "$PSCommandPath" -Mode Setup -ConfigureAzureResources -ConfigFile "$ConfigFile" -CreateSelfSignedCertificate
     Usar los recursos y el certificado existentes indicados en el JSON, sin sesión interactiva:
       powershell.exe -NoProfile -File "$PSCommandPath" -Mode Setup -ConfigFile "$ConfigFile"
   - TaskName, TaskPath, TaskRunAs y TaskRunTime guardan los valores ofrecidos por Setup.
     Editarlos en JSON no cambia la tarea: repita Setup y confirme su actualización.
   
   - Para Legacy LAPS use LapsAttribute: "ms-Mcs-AdmPwd".
   - Para Windows LAPS SIN cifrado use:
     LapsAttribute: "msLAPS-Password"
   - msLAPS-EncryptedPassword no está soportado; no desactive el cifrado para usar este script.

ARCHIVOS GENERADOS:
───────────────────
- $ConfigFile        (Configuración - NO incluye secretos)
- $PSScriptRoot\laps-backup.log  (Log de ejecuciones)
El log se escribe junto al script aunque el JSON esté en otra carpeta.

SOPORTE:
────────
Consulte los logs para diagnosticar problemas:
  Get-Content "$PSScriptRoot\laps-backup.log" -Tail 50

Para ajustar la instalación ejecute Setup nuevamente con el mismo -ConfigFile.
Por defecto usa los recursos del JSON sin iniciar sesión en Azure.
Solo -ConfigureAzureResources habilita consultas y cambios de recursos con autenticación interactiva.
Cancelar no revierte cambios locales ni recursos creados durante el aprovisionamiento.

"@

        Write-Host $postSetupMessage -ForegroundColor White
}

# ─────────────────────────────────────────────────────────────────────────────
#  MODO BACKUP — Leer LAPS desde AD y respaldar en Key Vault
# ─────────────────────────────────────────────────────────────────────────────

function Invoke-Backup {
    Write-Log "=== MODO BACKUP: Respaldo de contraseñas LAPS ===" -Level INFO

    # ── 1. Cargar configuración ─────────────────────────────────────────────
    $config = Get-Config -Path $ConfigFile
    Write-Log "Configuración cargada. Key Vault: $($config.KeyVaultName)" -Level INFO

    # ── 2. Verificar módulos ────────────────────────────────────────────────
    Initialize-BackupModules
    Disable-AzContextAutosave -Scope Process | Out-Null

    # ── 3. Autenticación en Azure ───────────────────────────────────────────
    Write-Log "Autenticando en Azure..." -Level INFO

    if ($config.AuthMethod -eq "ManagedIdentity") {
        # VM Azure con Managed Identity — sin secretos
        Invoke-WithRetry -OperationName "Connect-AzAccount Managed Identity" -Operation {
            Connect-AzAccount -Identity -Scope Process | Out-Null
        }
        Write-Log "Autenticado con Managed Identity." -Level SUCCESS

    } elseif ($config.AuthMethod -eq "ServicePrincipalCertificate" -or $config.AuthMethod -eq "ServicePrincipal") {
        $connected = $false

        # Se admite un certificado local existente o el autofirmado creado por Setup.
        if ($config.PSObject.Properties.Match("CertThumbprint").Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($config.CertThumbprint)) {
            $certStoreLocation = if ($config.PSObject.Properties.Match("CertStoreLocation").Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($config.CertStoreLocation)) {
                [string]$config.CertStoreLocation
            } else {
                "Cert:\LocalMachine\My"
            }

            $certItem = Resolve-CertificateFromStore -StoreLocation $certStoreLocation -Thumbprint $config.CertThumbprint

            Invoke-WithRetry -OperationName "Connect-AzAccount Service Principal (certificado)" -Operation {
                Connect-AzAccount `
                    -ServicePrincipal `
                    -TenantId             $config.TenantId `
                    -ApplicationId        $config.AppId `
                    -Scope                Process `
                    -CertificateThumbprint $config.CertThumbprint | Out-Null
            }

            Write-Log "Autenticado con Service Principal (certificado)." -Level SUCCESS
            $connected = $true
        }

        # Compatibilidad con configuraciones antiguas basadas en secreto.
        if (-not $connected -and $config.AuthMethod -eq "ServicePrincipal") {
            try {
                Import-Module Microsoft.PowerShell.SecretManagement -ErrorAction Stop
                $spSecret = Get-Secret -Name "LapsBackupSPSecret" -AsPlainText
                $secureSecret = ConvertTo-SecureString $spSecret -AsPlainText -Force
            } catch {
                throw "No se pudo autenticar con certificado ni recuperar el secreto legado del Service Principal."
            }

            $credential = New-Object System.Management.Automation.PSCredential(
                $config.AppId,
                $secureSecret
            )
            Invoke-WithRetry -OperationName "Connect-AzAccount Service Principal (secreto legado)" -Operation {
                Connect-AzAccount `
                    -ServicePrincipal `
                    -TenantId      $config.TenantId `
                    -Scope         Process `
                    -Credential    $credential | Out-Null
            }

            Write-Log "Autenticado con Service Principal (secreto legado)." -Level WARN
            $connected = $true
        }

        if (-not $connected) {
            throw "No fue posible autenticar el Service Principal. Revise AuthMethod y la configuración del certificado."
        }
    } else {
        throw "AuthMethod no reconocido: $($config.AuthMethod)"
    }

    Invoke-WithRetry -OperationName "Set-AzContext" -Operation {
        Set-AzContext -SubscriptionId $config.SubscriptionId | Out-Null
    }

    # ── 4. Leer equipos desde AD ────────────────────────────────────────────
    Write-Log "Consultando equipos en AD: $($config.ADSearchBase)" -Level INFO

    $expirationAttr = Get-LapsExpirationAttribute -LapsAttribute $config.LapsAttribute
    $computers = @(Get-ADComputer `
        -SearchBase $config.ADSearchBase `
        -Filter     { Enabled -eq $true } `
        -Properties @($config.LapsAttribute, $expirationAttr, "OperatingSystem", "DistinguishedName") `
        -ErrorAction Stop)

    Write-Log "Equipos encontrados: $($computers.Count)" -Level INFO

    # ── 5. Iterar y respaldar contraseñas ───────────────────────────────────
    $stats = @{ Success = 0; Skipped = 0; Failed = 0 }

    foreach ($computer in $computers) {
        $computerName = $computer.Name
        $rawLapsValue = [string]$computer.($config.LapsAttribute)
        $password     = $rawLapsValue

        if ($config.LapsAttribute -eq "msLAPS-Password" -and -not [string]::IsNullOrWhiteSpace($rawLapsValue)) {
            try {
                $lapsObject = $rawLapsValue | ConvertFrom-Json -ErrorAction Stop

                if ($lapsObject.PSObject.Properties.Match("p").Count -gt 0) {
                    $password = [string]$lapsObject.p
                } elseif ($lapsObject.PSObject.Properties.Match("Password").Count -gt 0) {
                    $password = [string]$lapsObject.Password
                } elseif ($lapsObject.PSObject.Properties.Match("password").Count -gt 0) {
                    $password = [string]$lapsObject.password
                } else {
                    Write-Log "[$computerName] msLAPS-Password no contiene campo de contraseña conocido; se omite." -Level WARN
                    $stats.Skipped++
                    continue
                }
            } catch {
                Write-Log "[$computerName] msLAPS-Password no es JSON válido; se omite por seguridad." -Level WARN
                $stats.Skipped++
                continue
            }
        }

        if ([string]::IsNullOrEmpty($password)) {
            Write-Log "[$computerName] Sin contraseña LAPS en AD, omitiendo." -Level WARN
            $stats.Skipped++
            continue
        }

        # Prefijo configurable (por defecto LAPS-) y nombre de equipo normalizado.
        $secretName = "$($config.SecretNamePrefix)$($computerName -replace '[^a-zA-Z0-9-]', '-')"

        # Fecha de rotación programada en AD, expresada como FILETIME.
        $expirationFileTime = $computer.$expirationAttr
        $expirationDate     = $null
        if ($expirationFileTime -and $expirationFileTime -ne 0) {
            $expirationDate = [DateTime]::FromFileTime($expirationFileTime)
        }

        # Tags para el secret (metadatos auditables)
        $tags = @{
            ComputerName       = Convert-ToKeyVaultTagValue -Value $computerName
            DistinguishedName  = Convert-ToKeyVaultTagValue -Value $computer.DistinguishedName
            OperatingSystem    = Convert-ToKeyVaultTagValue -Value $computer.OperatingSystem
            LapsExpiration     = Convert-ToKeyVaultTagValue -Value $(if ($expirationDate) { $expirationDate.ToString("o") } else { "Unknown" })
            BackupTimestamp    = Convert-ToKeyVaultTagValue -Value (Get-Date -Format "o")
            Source             = Convert-ToKeyVaultTagValue -Value "LAPS-AD-Backup"
        }

        try {
            $securePassword = ConvertTo-SecureString $password -AsPlainText -Force

            # Cada escritura crea una versión; Expires solo se agrega si AD informa una fecha.
            $setSecretParams = @{
                VaultName   = $config.KeyVaultName
                Name        = $secretName
                SecretValue = $securePassword
                Tag         = $tags
            }
            if ($expirationDate) {
                $setSecretParams["Expires"] = $expirationDate.AddDays(1)  # +1 día de margen
            }

            Invoke-WithRetry -OperationName "Set-AzKeyVaultSecret $secretName" -Operation {
                Set-AzKeyVaultSecret @setSecretParams | Out-Null
            }

            Write-Log "[$computerName] Contraseña respaldada como secret '$secretName'." -Level SUCCESS
            $stats.Success++

        } catch {
            Write-Log "[$computerName] ERROR al respaldar: $_" -Level ERROR
            $stats.Failed++
        }
    }

    # ── 6. Resumen ──────────────────────────────────────────────────────────
    Write-Log "=== RESUMEN DEL RESPALDO ===" -Level INFO
    Write-Log "  Exitosos : $($stats.Success)" -Level SUCCESS
    Write-Log "  Omitidos : $($stats.Skipped)" -Level WARN
    Write-Log "  Fallidos : $($stats.Failed)"  -Level $(if ($stats.Failed -gt 0) { "ERROR" } else { "INFO" })

    if ($stats.Failed -gt 0 -or $stats.Success -eq 0) {
        throw "Respaldo incompleto: $($stats.Failed) fallidos y $($stats.Success) exitosos. Confirme permisos de la cuenta de servicio, OU y variante LAPS. Revise $PSScriptRoot\laps-backup.log."
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  PUNTO DE ENTRADA
# ─────────────────────────────────────────────────────────────────────────────

try {
    switch ($Mode) {
        "Setup"  { Invoke-Setup  }
        "Backup" { Invoke-Backup }
    }
} catch {
    Write-Log "ERROR FATAL: $_" -Level ERROR
    Write-Log "Stack Trace: $($_.ScriptStackTrace)" -Level ERROR
    exit 1
}
