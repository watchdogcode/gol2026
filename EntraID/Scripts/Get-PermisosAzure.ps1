#Requires -Version 5.1
<#
.SYNOPSIS
Exporta las asignaciones Azure RBAC de las suscripciones accesibles de un tenant.
.DESCRIPTION
Instala Az.Accounts y Az.Resources para el usuario actual si faltan, solicita
autenticacion interactiva y genera un CSV de permisos y otro de cobertura.
Solo consulta Azure: no crea ni modifica asignaciones.

Incluye asignaciones en suscripciones, grupos de recursos y recursos, y las
asignaciones heredadas visibles desde ambitos superiores. Una asignacion
heredada puede aparecer una vez por cada suscripcion a la que aplica.
No expande los miembros de grupos, ni incluye roles de Entra ID, elegibilidad
PIM no activada, permisos del plano de datos, deny assignments o permisos
efectivos calculados. Las condiciones RBAC se exportan sin evaluarlas.

Se requiere lectura de suscripciones, Microsoft.Authorization/roleAssignments/read
y Microsoft.Authorization/roleDefinitions/read en los ambitos consultados.
Los nombres pueden quedar vacios si no se permite consultar Microsoft Graph;
se conserva siempre el ObjectId devuelto por Azure.

Si una suscripcion falla, guarda los resultados disponibles y la cobertura,
y termina con un error para no presentar un informe parcial como completo.
Proteja los CSV: contienen informacion de identidades y autorizaciones.
.PARAMETER TenantId
GUID del tenant de Microsoft Entra ID. Si se omite, se solicita.
.PARAMETER OutputPath
Ruta del CSV. Por defecto, se guarda junto al script con fecha y hora.
El informe de cobertura se guarda al lado con el sufijo _cobertura.
No sobrescribe archivos existentes.
.PARAMETER Delimiter
Separador del CSV; punto y coma por defecto, adecuado para Excel en espanol.
.EXAMPLE
.\Get-PermisosAzure.ps1
.EXAMPLE
.\Get-PermisosAzure.ps1 -TenantId '11111111-1111-1111-1111-111111111111' -OutputPath '.\reportes\permisos.csv'
.NOTES
Compatible con Windows PowerShell 5.1 y PowerShell 7. Se recomienda PowerShell 7.
Necesita acceso a PowerShell Gallery y a los puntos de autenticacion de Azure.
No requiere ejecutar como administrador ni cambiar la politica de ejecucion.
#>
[CmdletBinding()]
param(
    [string]$TenantId,
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath = (Join-Path $PSScriptRoot ("PermisosAzure_{0}.csv" -f (Get-Date -Format 'yyyyMMdd_HHmmss_fff'))),
    [char]$Delimiter = ';'
)

$ErrorActionPreference = 'Stop'
if (-not $TenantId) {
    $TenantId = Read-Host 'Introduce el Tenant ID (GUID) que deseas consultar'
}
$tenantGuid = [guid]::Empty
if (-not [guid]::TryParse($TenantId, [ref]$tenantGuid) -or $tenantGuid -eq [guid]::Empty) {
    throw 'TenantId debe ser un GUID valido y distinto de cero.'
}
$TenantId = $tenantGuid.ToString()
$OutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
if ([IO.Path]::GetExtension($OutputPath) -ne '.csv') {
    throw 'OutputPath debe terminar en .csv.'
}
$coveragePath = Join-Path (Split-Path $OutputPath -Parent) (
    [IO.Path]::GetFileNameWithoutExtension($OutputPath) + '_cobertura.csv'
)
foreach ($file in @($OutputPath, $coveragePath)) {
    if (Test-Path -LiteralPath $file) {
        throw "El archivo ya existe; elige otra ruta: $file"
    }
}

$requiredModules = @('Az.Accounts', 'Az.Resources')
$missingModules = @($requiredModules | Where-Object { -not (Get-Module -ListAvailable -Name $_) })
if ($missingModules.Count -gt 0) {
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        if (-not (Get-PackageProvider -Name NuGet -ListAvailable -ErrorAction SilentlyContinue)) {
            Install-PackageProvider -Name NuGet -MinimumVersion '2.8.5.201' -Scope CurrentUser -Force | Out-Null
        }
    }
    $gallery = Get-PSRepository | Where-Object Name -EQ 'PSGallery'
    if (-not $gallery) {
        Register-PSRepository -Default
        $gallery = Get-PSRepository -Name PSGallery
    }
    if ($gallery.SourceLocation.TrimEnd('/') -ne 'https://www.powershellgallery.com/api/v2') {
        throw 'PSGallery no apunta a la fuente oficial. Revisar la configuracion antes de instalar.'
    }
    foreach ($module in $missingModules) {
        Write-Host "Instalando $module para el usuario actual..."
        Install-Module -Name $module -Repository PSGallery -Scope CurrentUser -Force
    }
}
foreach ($module in $requiredModules) {
    Import-Module -Name $module
}

Write-Host "Inicia sesion en el tenant $TenantId."
$login = Connect-AzAccount -Tenant $TenantId -Scope Process -SkipContextPopulation
if (-not $login.Context -or $login.Context.Tenant.Id -ne $TenantId) {
    throw 'La autenticacion no devolvio un contexto del tenant solicitado.'
}
$subscriptions = @(Get-AzSubscription -TenantId $TenantId -DefaultProfile $login.Context)
if ($subscriptions.Count -eq 0) {
    throw 'No se encontraron suscripciones accesibles. Verificar el tenant y los permisos.'
}

$rows = [Collections.Generic.List[object]]::new()
$coverage = [Collections.Generic.List[object]]::new()
$exportedAt = [datetime]::UtcNow.ToString('o')
$columns = @(
    'FechaConsultaUTC', 'TenantId', 'SuscripcionId', 'SuscripcionNombre',
    'AsignacionId', 'PrincipalId', 'PrincipalNombre', 'PrincipalInicioSesion',
    'PrincipalTipo', 'RolNombre', 'RolDefinicionId', 'AmbitoAsignacion',
    'HeredadaEnSuscripcion', 'Condicion', 'VersionCondicion'
)

foreach ($subscription in $subscriptions) {
    Write-Host "Consultando: $($subscription.Name) [$($subscription.Id)]"
    try {
        $context = Set-AzContext -Subscription $subscription.Id -Tenant $TenantId -Scope Process
        $scope = "/subscriptions/$($subscription.Id)"
        # La consulta sin Scope incluye recursos hijos; AtScope agrega los ancestros.
        $assignments = @(Get-AzRoleAssignment -DefaultProfile $context)
        $assignments += @(Get-AzRoleAssignment -Scope $scope -AtScope -DefaultProfile $context)
        $seen = @{}
        $subscriptionRows = @(
            foreach ($assignment in $assignments) {
                if (-not $assignment.RoleAssignmentId -or -not $assignment.ObjectId -or -not $assignment.Scope) {
                    throw 'Azure devolvio una asignacion sin identificador, principal o ambito.'
                }
                $assignmentId = [string]$assignment.RoleAssignmentId
                if ($seen.ContainsKey($assignmentId)) {
                    continue
                }
                $seen[$assignmentId] = $true
                $assignmentScope = ([string]$assignment.Scope).TrimEnd('/')
                $insideSubscription = $assignmentScope -ieq $scope -or $assignmentScope.StartsWith(
                    "$scope/", [StringComparison]::OrdinalIgnoreCase
                )
                [pscustomobject][ordered]@{
                    FechaConsultaUTC        = $exportedAt
                    TenantId                = $TenantId
                    SuscripcionId           = $subscription.Id
                    SuscripcionNombre       = $subscription.Name
                    AsignacionId            = $assignmentId
                    PrincipalId             = $assignment.ObjectId
                    PrincipalNombre         = $assignment.DisplayName
                    PrincipalInicioSesion   = $assignment.SignInName
                    PrincipalTipo           = $assignment.ObjectType
                    RolNombre               = $assignment.RoleDefinitionName
                    RolDefinicionId         = $assignment.RoleDefinitionId
                    AmbitoAsignacion        = $assignment.Scope
                    HeredadaEnSuscripcion    = -not $insideSubscription
                    Condicion               = $assignment.Condition
                    VersionCondicion        = $assignment.ConditionVersion
                }
            }
        )
        foreach ($row in $subscriptionRows) {
            $rows.Add($row)
        }
        $coverage.Add([pscustomobject][ordered]@{
            FechaConsultaUTC = $exportedAt
            TenantId = $TenantId
            SuscripcionId = $subscription.Id
            SuscripcionNombre = $subscription.Name
            EstadoSuscripcion = $subscription.State
            EstadoConsulta = 'Correcto'
            Asignaciones = $subscriptionRows.Count
            Error = ''
        })
    }
    catch {
        $message = $_.Exception.Message
        $coverage.Add([pscustomobject][ordered]@{
            FechaConsultaUTC = $exportedAt
            TenantId = $TenantId
            SuscripcionId = $subscription.Id
            SuscripcionNombre = $subscription.Name
            EstadoSuscripcion = $subscription.State
            EstadoConsulta = 'Error'
            Asignaciones = 0
            Error = $message
        })
        Write-Warning "No se pudo completar $($subscription.Name): $message"
    }
}

$directory = Split-Path $OutputPath -Parent
if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
    New-Item -Path $directory -ItemType Directory -Force | Out-Null
}
$encoding = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }
if ($rows.Count -gt 0) {
    $rows | Select-Object -Property $columns |
        Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding $encoding -Delimiter $Delimiter -NoClobber
}
else {
    # Un informe sin asignaciones conserva los encabezados, sin inventar filas.
    $emptyRow = [ordered]@{}
    foreach ($column in $columns) { $emptyRow[$column] = '' }
    $header = [pscustomobject]$emptyRow | ConvertTo-Csv -NoTypeInformation -Delimiter $Delimiter | Select-Object -First 1
    $stream = [IO.File]::Open($OutputPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $bytes = [Text.UTF8Encoding]::new($true).GetPreamble() +
            [Text.Encoding]::UTF8.GetBytes($header + [Environment]::NewLine)
        $stream.Write($bytes, 0, $bytes.Length)
    }
    finally {
        $stream.Dispose()
    }
}
$coverage | Export-Csv -LiteralPath $coveragePath -NoTypeInformation -Encoding $encoding -Delimiter $Delimiter -NoClobber
$failures = @($coverage | Where-Object EstadoConsulta -EQ 'Error')
Write-Host "CSV de permisos: $OutputPath"
Write-Host "CSV de cobertura: $coveragePath"
Write-Host "Asignaciones: $($rows.Count). Suscripciones consultadas: $($subscriptions.Count). Errores: $($failures.Count)."
Write-Warning 'La cobertura depende de los permisos de la cuenta. No es un calculo de acceso efectivo ni un inventario de suscripciones invisibles para ella.'
if ($failures.Count -gt 0) {
    throw "Exportacion parcial: $($failures.Count) suscripcion(es) con errores. Revisar el CSV de cobertura."
}
if ($rows.Count -eq 0) {
    Write-Warning 'Las consultas no devolvieron asignaciones. Revisar cobertura y permisos antes de concluir que no existen.'
}