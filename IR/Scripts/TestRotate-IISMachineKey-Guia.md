# Guía de operación: TestRotate-IISMachineKey.ps1

**Versión documentada:** 1.3.  
**Fecha de revisión del documento:** 31 de diciembre de 2026.  
**Archivo:** [TestRotate-IISMachineKey.ps1](./TestRotate-IISMachineKey.ps1).

Esta guía describe el comportamiento del código actual. No es una certificación de seguridad, una auditoría de vulnerabilidades ni una garantía de compatibilidad con las aplicaciones.

> **Regla principal:** sin `-RotateKeys`, el script no rota llaves ni detiene IIS. Con `-RotateKeys`, puede modificar configuraciones, eliminar llaves autogeneradas y detener/iniciar IIS en todo el servidor. Úselo únicamente con aprobación, ventana de mantenimiento y recuperación probada.

## Contenido

1. [Propósito y alcance](#1-propósito-y-alcance).
2. [Requisitos de ejecución](#2-requisitos-de-ejecución).
3. [Validaciones por sistema operativo](#3-validaciones-por-sistema-operativo).
4. [Reinicios pendientes](#4-reinicios-pendientes).
5. [Flujo de ejecución](#5-flujo-de-ejecución).
6. [Modos de rotación](#6-modos-de-rotación).
7. [Parámetros](#7-parámetros).
8. [Variables de entorno y marcador](#8-variables-de-entorno-y-marcador).
9. [Ejecución local](#9-ejecución-local).
10. [Ejecución individual remota](#10-ejecución-individual-remota).
11. [Ejecución masiva por CSV](#11-ejecución-masiva-por-csv).
12. [Respaldos y evidencia de originales](#12-respaldos-y-evidencia-de-originales).
13. [Log individual](#13-log-individual).
14. [Resultados y códigos de salida](#14-resultados-y-códigos-de-salida).
15. [Solución de problemas](#15-solución-de-problemas).
16. [Recuperación, riesgos y límites](#16-recuperación-riesgos-y-límites).
17. [Lista de comprobación de operación](#17-lista-de-comprobación-de-operación).
18. [Referencia técnica y fuentes](#18-referencia-técnica-y-fuentes).

## 1. Propósito y alcance

El script verifica una política de requisitos de Windows Server, IIS y .NET Framework. Si se autoriza expresamente y los controles lo permiten, rota las llaves ASP.NET `machineKey` que descubre y elimina valores `AutoGenKey*` en las ubicaciones de registro contempladas.

Las llaves `machineKey` participan en validación y cifrado de determinadas funciones ASP.NET clásicas. Cambiarlas puede invalidar cookies de autenticación, ViewState y otros datos protegidos. No equivalen a certificados TLS, contraseñas de usuarios ni llaves de todas las tecnologías web.

### Qué realiza

- Detecta el perfil de Windows Server por build e identifica la versión instalada de .NET Framework mediante `Release`.
- Comprueba versiones de cuatro copias de `System.Web.dll`, IIS y reinicios pendientes.
- Lee `applicationHost.config` para descubrir directorios virtuales y application pools.
- Inspecciona los `web.config` descubiertos y los globales de los runtimes v2/v4, en 32 y 64 bits.
- Reporta llaves explícitas y presencia de contraseñas en cadenas de conexión, sin mostrar los valores de las llaves o contraseñas.
- Respalda todos los `web.config` descubiertos antes de detener IIS, cuando se solicita rotar.
- Conserva evidencia cifrada de configuraciones y valores originales de registro.
- Permite ejecución individual o secuencial en varios servidores mediante WinRM y CSV.

### Qué no realiza

- No instala actualizaciones, habilita roles, reinicia Windows ni configura WinRM.
- No cambia contraseñas de cadenas de conexión.
- No coordina llaves entre nodos de una granja web.
- No comprueba automáticamente la salud funcional de las aplicaciones.
- No restaura automáticamente cambios ni elimina respaldos antiguos.
- No resuelve completamente `machine.config`, `configSource`, configuraciones heredadas ni todas las llaves efectivas.
- No realiza una búsqueda recursiva de todos los `web.config` del disco.

## 2. Requisitos de ejecución

| Requisito | Consideración |
|---|---|
| Consola | Windows PowerShell 5.1; preferentemente proceso de 64 bits. PowerShell 7 no es el entorno documentado. |
| Privilegios | Administrador con elevación efectiva, o SYSTEM. Ser miembro de Administradores sin elevación puede no bastar. |
| Sistema operativo | Uno de los perfiles de la sección 3. Builds desconocidos quedan bloqueados. |
| Componentes | IIS, .NET Framework admitido y característica `NET-Framework-Core` instalada. |
| Herramientas del sistema | Acceso a los cmdlets de mantenimiento de Windows, `iisreset.exe`, `icacls.exe` y `reg.exe`. |
| Archivos y registro | Permisos para leer configuraciones, resolver cuentas, inspeccionar registro y, al rotar, modificar lo contemplado. |
| Almacenamiento | Espacio para logs, copias completas de configuración y evidencia cifrada. No hay limpieza automática. |
| Aplicaciones | Aprobación del propietario y análisis de dependencias de llaves fijas, sesiones y datos cifrados. |
| Remoting | WinRM habilitado, DNS/conectividad, firewall y cuenta autorizada en el endpoint `Microsoft.PowerShell`. |
| Recuperación | Respaldo del servidor y procedimiento probado; la evidencia del script no reemplaza una estrategia integral. |

Para consultar la versión del host y la arquitectura:

```powershell
$PSVersionTable.PSVersion
[Environment]::Is64BitProcess
```

En un endpoint restringido, las operaciones de creación de bloques de script, procesos o acceso al registro podrían estar prohibidas. Utilice un endpoint administrativo autorizado; no desactive políticas de seguridad para forzar la ejecución.

SharePoint queda fuera del alcance cuando se detecta el servicio `SPTimerV4`. Use su procedimiento específico de rotación.

## 3. Validaciones por sistema operativo

Los siguientes son **mínimos codificados en esta versión**, no una consulta dinámica del nivel de parche más reciente.

### 3.1 Windows y .NET Framework v2

| Windows Server | Build identificado | Mínimo Windows | .NET Framework admitido | Mínimo de System.Web.dll v2, ambas arquitecturas |
|---|---:|---|---|---|
| 2016 | `14393` | `14393.9784` | 4.6.2 a 4.8 | `2.0.50727.8990` |
| 2019 | `17763` | `17763.9623` | 4.7.2 a 4.8 | `2.0.50727.9077` |
| 2022 | `20348` | `20348.6016` | 4.8 a 4.8.1 | `2.0.50727.9192` |
| 2025 | `26100` | `26100.34029` | 4.8.1 | `2.0.50727.9192` |

Para Server 2025, si el build no alcanza el mínimo, el código admite como alternativa alguno de estos hotpatches reportados por `Win32_QuickFixEngineering`: `KB5134633`, `KB5143439` o `KB5143588`. No acepta automáticamente cualquier hotpatch posterior.

**Server 2016:** el mínimo Windows es una política histórica del script, no un requisito específico de corrección de IIS2Bleed. La versión `2.0.50727.8990` de `System.Web.dll` cumple su umbral corregido; no se le exige el mínimo `9077` de Server 2019.

### 3.2 Release y mínimo de System.Web.dll v4

| Release instalado | Mínimo de System.Web.dll v4 |
|---|---|
| Desde `394802` y menor que `528040` | `4.7.4152.0` |
| Desde `528040` y menor que `533320` | `4.8.4813.0` |
| Desde `533320` | `4.8.9366.0` |

Además, el perfil restringe `Release`:

- Server 2016: `394802 <= Release < 533320`.
- Server 2019: `461808 <= Release < 533320`.
- Server 2022: `Release >= 528040`.
- Server 2025: `Release >= 533320`.

Los números son comparaciones del código, no una garantía de soporte de futuros runtimes.

### 3.3 DLL verificadas

Se comprueban estas rutas relativas a `%windir%\Microsoft.NET`:

```text
Framework\v2.0.50727\System.Web.dll
Framework64\v2.0.50727\System.Web.dll
Framework\v4.0.30319\System.Web.dll
Framework64\v4.0.30319\System.Web.dll
```

`Framework` corresponde a 32 bits y `Framework64` a 64 bits. Las DLL v2 forman parte del runtime usado por .NET Framework 3.5.

Cada archivo debe cumplir `MSRCMet` y `VEXMet`. En los perfiles actuales ambos utilizan el mismo mínimo específico del sistema operativo/runtime. Los nombres de los campos no implican dos escáneres ni una certificación externa.

### 3.4 Orden y alcance de los checks

| Check | Qué exige |
|---|---|
| `WindowsBaseline` | Instalación de servidor, perfil reconocido y build/hotpatch admitido. |
| `IISInstalled` | Información de versión de IIS disponible en el registro. |
| `NETConfiguration` | `Release` admitido y `NET-Framework-Core` en estado `Installed`. |
| Las cuatro rutas de DLL | Versiones que cumplan ambos mínimos. |
| `NoPendingReboot` | Ninguna de las cuatro señales de la sección 4 activa. |

Si falla `WindowsBaseline` o `IISInstalled`, la función termina esa fase sin ejecutar los checks posteriores. **Una lista de fallos que solo contiene WindowsBaseline no demuestra que .NET o reinicios pendientes hayan sido verificados.**

Un requisito incumplido normalmente produce `BLOCKED`. Si no puede obtenerse un dato requerido, por ejemplo `Release`, UBR o una DLL, puede producirse `ERROR`.

El listado de paquetes instalados es informativo: no se exige que todos los KB citados en esta guía aparezcan literalmente en él.

## 4. Reinicios pendientes

El check `NoPendingReboot` falla si cualquiera de las siguientes señales es verdadera:

| Campo del resultado | Detección | Causas posibles |
|---|---|---|
| `CBSRebootPending` | Existe `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`. | Actualización acumulativa, instalación/eliminación de roles o mantenimiento de componentes pendiente de reinicio. |
| `WURebootPending` | Existe `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`. | Windows Update instaló cambios que requieren reiniciar; reinicio aplazado por operación o política. |
| `PendingFileRename` | El valor `PendingFileRenameOperations` tiene contenido. | Un instalador, agente, antivirus o controlador programó reemplazar, renombrar o eliminar archivos en uso. |
| `PendingFileRename2` | El valor `PendingFileRenameOperations2` tiene contenido. | Operaciones adicionales sobre archivos que deben completarse al arrancar. |

Los dos últimos valores se leen en `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager`.

Un indicador no identifica por sí solo al programa responsable. Puede haber entradas residuales. Revise las instalaciones en curso, programe un reinicio autorizado y vuelva a verificar. Si persiste, investigue la causa: **no borre entradas del registro únicamente para pasar el control**.

## 5. Flujo de ejecución

### 5.1 Sin autorización de rotación

1. En ejecución individual normal, prepara el log y sus carpetas protegidas.
2. Verifica Windows, IIS, .NET y reinicios pendientes.
3. Si procede, descubre configuraciones y application pools y revisa sus cuentas.
4. Bloquea ante inventario ilegible/cifrado detectado o cuentas no resueltas.
5. Revisa el marcador de una rotación anterior.
6. Devuelve el resultado sin cambiar llaves ni detener IIS.

Este modo no es totalmente libre de escrituras: puede crear carpetas/logs y escribir el UDF opcional si `ResultUDF` está definido.

### 5.2 Con `-RotateKeys`

1. Solicita confirmación antes de la verificación, salvo supresión explícita.
2. Ejecuta las comprobaciones anteriores; `-Force` no las evita.
3. Crea un directorio de ejecución y su subdirectorio de evidencia con permisos restringidos.
4. Copia completos todos los `web.config` descubiertos; crea evidencia cifrada y compara SHA-256 con el origen.
5. Intenta detener IIS con `iisreset /stop`.
6. Captura los valores originales `AutoGenKey*` por SID; inspecciona vistas HKLM y ubicaciones HKU contempladas.
7. Puede cargar temporalmente un `NTUSER.DAT` de perfil no cargado; intenta descargarlo al terminar.
8. Guarda la evidencia cifrada de registro y el manifiesto.
9. Antes de modificar cada archivo con llaves explícitas, vuelve a comparar su hash con el respaldo.
10. Modifica las llaves explícitas según `KeyMode`.
11. Elimina los valores autogenerados contemplados para las identidades de los pools.
12. En `finally`, después de un intento de parada, intenta arrancar IIS y recuperar servicios que estaban activos.
13. Si no se reportó error de rotación, escribe el marcador y devuelve `DONE`.

La evidencia se guarda antes de modificar llaves, pero un error posterior puede dejar cambios parciales. Un intento de arranque no garantiza que IIS o las aplicaciones queden sanos.

## 6. Modos de rotación

| Modo | Tratamiento de llaves explícitas | Consideraciones |
|---|---|---|
| `Remove` | Sustituye los atributos explícitos encontrados por `AutoGenerate,IsolateApps`. | No elimina necesariamente el elemento XML. Inadecuado cuando la aplicación necesita llaves fijas o compartidas. |
| `Replace` | Genera nuevos valores para los atributos que antes eran explícitos. | Conserva agrupaciones del mismo par de valores originales dentro de esa ejecución; no sincroniza servidores. |

Ambos modos eliminan también los valores `AutoGenKey*` contemplados. Los atributos que ya son autogenerados no se convierten en explícitos por usar `Replace`.

`Replace` usa el generador criptográfico del sistema. Genera 64 bytes para validación; para descifrado usa 32 bytes por defecto, 24 si el atributo indica `3DES` y 8 si indica `DES`. Esto describe el código, **no recomienda algoritmos heredados ni moderniza la configuración criptográfica existente**.

No hay filtro de sitio, pool o aplicación: el alcance es lo descubierto en el servidor.

## 7. Parámetros

Hay dos conjuntos: **individual** y **CSV**. Proporcionar `-CsvPath` selecciona CSV.

| Parámetro | Tipo / valores | Disponibilidad | Comportamiento |
|---|---|---|---|
| `-RotateKeys` | Switch | Ambos | Autoriza rotar solo después de checks satisfactorios. Ausente: no rota. |
| `-Apply` | Alias de `RotateKeys` | Ambos | Compatibilidad; se recomienda el nombre `RotateKeys`. |
| `-KeyMode` | `Remove`, `Replace` | Ambos | Predeterminado `Remove`, salvo variable de entorno local cuando el parámetro no se especifica. |
| `-Force` | Switch | Ambos | Permite repetir frente a un marcador previo; no evita requisitos. |
| `-CsvPath` | String | CSV; obligatorio | Archivo local con columna `ComputerName` y al menos un destino. |
| `-Credential` | PSCredential | CSV | Credencial en memoria; si falta, se usa la identidad actual. |
| `-Authentication` | `Default`, `Kerberos`, `Negotiate` | CSV | Predeterminado `Default`; debe ser compatible con el entorno. |
| `-UseSSL` | Switch | CSV | WinRM HTTPS con validación de certificado habilitada. |
| `-OutputCsv` | String | CSV | Exporta resumen en el iniciador. El directorio padre debe existir. |
| `-LogPath` | String | Individual | Nombre nuevo de log en directorio privado existente. No sobrescribe logs. |
| `-PassThru` | Switch | Individual | Devuelve objeto estructurado, sin UDF ni salida formateada; suprime el log automático salvo `LogPath`. |
| `-Confirm` | Parámetro común | Ambos | Controla confirmación de rotación. `-Confirm:$false` la suprime. |
| `-WhatIf` | Parámetro común | Ambos | Con `RotateKeys`, describe intención y retorna antes de verificar, crear logs o respaldar. |

### Combinaciones importantes

- `-LogPath` y `-PassThru` no se aceptan junto con `-CsvPath`.
- El modo CSV ya invoca internamente el modo individual con `PassThru`.
- `-Force:$false` evita heredar autorización de repetición de la variable local `Force`.
- `-WhatIf` **no es una prueba de requisitos**. Para verificar realmente, ejecute sin `RotateKeys`.
- No se debe confiar en `-WhatIf` sin `RotateKeys` para impedir las escrituras normales de logs/UDF: la salida anticipada corresponde a la solicitud de rotación.
- Cancelar la confirmación no genera un resultado completo de verificación.

## 8. Variables de entorno y marcador

| Variable | Efecto |
|---|---|
| `KeyMode` | En modo individual, valor por defecto si no se pasa el parámetro. Valores no admitidos producen error. |
| `Force` | `1`, `true` o `yes` permiten repetir una rotación marcada, salvo parámetro explícito contrario. |
| `ResultUDF` | Si es un entero de 1 a 30, escribe el resumen individual en el campo Datto correspondiente. |
| `Apply` | Ignorada para autorizar rotación. No reemplaza `-RotateKeys`. |

Los parámetros explícitos `KeyMode` y `Force` se escriben en el entorno del proceso individual; pueden persistir en una consola o sesión reutilizada. Para ejecuciones deterministas, indíquelos expresamente.

Para evitar la escritura opcional de Datto:

```powershell
$env:ResultUDF = ''
```

El UDF se escribe en `HKLM\SOFTWARE\CentraStage`, valor `CustomN`, con resumen limitado a 255 caracteres. Puede escribirse incluso ante un resultado bloqueado. `PassThru` y CSV omiten esa escritura. Un fallo del UDF se muestra, pero no sustituye el estado de rotación ya calculado.

El marcador de rotación está en:

```text
HKLM\SOFTWARE\Axon\IISKeyRotate
    RotatedAt
    KeyMode
```

El marcador no demuestra la salud de la aplicación ni que ninguna otra herramienta haya cambiado llaves después.

## 9. Ejecución local

Los ejemplos suponen que guardó el script en `C:\Scripts`. Ajuste la ubicación a su copia real. Abra Windows PowerShell 5.1 elevado.

### 9.1 Consultar la ayuda

```powershell
Get-Help 'C:\Scripts\TestRotate-IISMachineKey.ps1' -Full
Get-Help 'C:\Scripts\TestRotate-IISMachineKey.ps1' -Examples
Get-Help 'C:\Scripts\TestRotate-IISMachineKey.ps1' -Parameter RotateKeys
```

### 9.2 Verificar sin rotar

```powershell
$env:ResultUDF = ''
& 'C:\Scripts\TestRotate-IISMachineKey.ps1' -Force:$false -KeyMode Remove
```

Crea log automático. No crea respaldos de rotación ni evidencia de llaves.

**En ISE y en consola debe conservar el operador `&`**: una ruta entre comillas sin `&` es texto y provoca `Unexpected token` al agregar parámetros.

### 9.3 Obtener un objeto para diagnóstico

```powershell
$resultado = & 'C:\Scripts\TestRotate-IISMachineKey.ps1' -PassThru -Force:$false -KeyMode Remove
$resultado | Select-Object ComputerName, Status, Detail
$resultado.Verification.Checks | Format-Table -AutoSize -Wrap
$resultado.Verification.NetResults | Format-Table -AutoSize
$resultado.Verification.Reboot | Format-List
```

No crea log automático. En este modo evalúe `Status`, no un código de proceso. Los campos de verificación pueden estar vacíos si hubo un error o una salida temprana.

### 9.4 Previsualizar intención

```powershell
& 'C:\Scripts\TestRotate-IISMachineKey.ps1' -RotateKeys -WhatIf
```

No verifica requisitos ni estima cuántas llaves cambiarían.

### 9.5 Rotar con Remove y confirmación

**Operación real; requiere aprobación y mantenimiento.**

```powershell
$env:ResultUDF = ''
& 'C:\Scripts\TestRotate-IISMachineKey.ps1' -RotateKeys -KeyMode Remove -Force:$false
```

### 9.6 Rotar con Replace

**Operación real. No usar como coordinación de granja web.**

```powershell
$env:ResultUDF = ''
& 'C:\Scripts\TestRotate-IISMachineKey.ps1' -RotateKeys -KeyMode Replace -Force:$false
```

### 9.7 Repetir una rotación previamente marcada

Solo después de comprobar el estado del servidor y autorizar otra rotación:

```powershell
$env:ResultUDF = ''
& 'C:\Scripts\TestRotate-IISMachineKey.ps1' -RotateKeys -KeyMode Remove -Force
```

Cada repetición genera nuevos respaldos y puede invalidar nuevamente sesiones/datos.

### 9.8 Seleccionar un log y conservar salida estructurada

El directorio `Logs` debe existir y cumplir los permisos privados; por ejemplo, tras una ejecución individual normal.

```powershell
$log = Join-Path $env:ProgramData ('IISKeyRotate\Logs\verificacion-' + [guid]::NewGuid().ToString('N') + '.jsonl')
$resultado = & 'C:\Scripts\TestRotate-IISMachineKey.ps1' -PassThru -LogPath $log -Force:$false
$resultado | Select-Object Status, Detail, LogPath
```

Agregar `-RotateKeys` convierte la operación en rotación autorizada, sujeta a confirmación y verificaciones.

## 10. Ejecución individual remota

### 10.1 Usar una sesión ya abierta: solo verificar

`$session` debe contener una `PSSession` abierta y autorizada:

```powershell
Get-PSSession | Format-Table Id, ComputerName, State, ConfigurationName

Invoke-Command -Session $session -FilePath 'C:\Scripts\TestRotate-IISMachineKey.ps1'
```

`FilePath` apunta al archivo del equipo iniciador. PowerShell envía el contenido al destino; no necesita copiar previamente el archivo. El log se crea en el servidor remoto.

Revise las variables de entorno remotas: en este ejemplo individual se aplican las reglas de `Force`, `KeyMode` y `ResultUDF` del destino.

### 10.2 Sesión abierta: verificar con opciones explícitas

```powershell
$contenido = Get-Content -LiteralPath 'C:\Scripts\TestRotate-IISMachineKey.ps1' -Raw

Invoke-Command -Session $session -ScriptBlock {
    param([string]$contenido)
    $env:ResultUDF = ''
    & ([scriptblock]::Create($contenido)) -Force:$false -KeyMode Remove
} -ArgumentList $contenido
```

No rota, conserva log automático remoto y deja abierta la sesión.

### 10.3 Sesión abierta: verificar y rotar

**Operación real. `Confirm:$false` suprime la pregunta; ejecútelo solo con autorización previa.**

```powershell
$contenido = Get-Content -LiteralPath 'C:\Scripts\TestRotate-IISMachineKey.ps1' -Raw

Invoke-Command -Session $session -ScriptBlock {
    param([string]$contenido)
    $env:ResultUDF = ''
    & ([scriptblock]::Create($contenido)) -RotateKeys -KeyMode Remove -Force:$false -Confirm:$false
} -ArgumentList $contenido
```

Logs, respaldos y evidencia permanecen en el destino. No se transfieren automáticamente al iniciador.

### 10.4 Crear una sesión cuando no existe

Solo si no cuenta ya con una sesión:

```powershell
$session = New-PSSession -ComputerName 'srv-iis2016.contoso.local' -Authentication Kerberos
```

Cuando termine de usar una sesión que usted creó:

```powershell
Remove-PSSession -Session $session
```

No cierre sesiones compartidas que otros procesos necesiten. No deshabilite validaciones TLS ni configure `TrustedHosts` con comodines para resolver problemas de conexión.

## 11. Ejecución masiva por CSV

### 11.1 Estructura de entrada

Archivo separado por comas, con columna `ComputerName`:

```csv
ComputerName
srv-iis2016.contoso.local
srv-iis2019.contoso.local
srv-iis2022.contoso.local
srv-iis2025.contoso.local
```

- Incluya al menos una fila válida y un destino por fila.
- No incluya credenciales.
- No es necesario indicar sistema operativo, build o versión .NET.
- Se aceptan nombres, FQDN y direcciones IPv4; no IPv6 ni expresiones con comodines.
- Se eliminan espacios alrededor del nombre y se deduplica sin distinguir mayúsculas.
- El filtro de nombres no sustituye la resolución DNS ni valida que una dirección exista.
- No use filas con `ComputerName` vacío. Las filas importadas inválidas rechazan todo el lote antes de contactar servidores.
- Use coma como separador; algunos Excel regionales exportan con punto y coma y requieren corrección.

Para crear un archivo de ejemplo, use una ruta nueva y un directorio existente:

```powershell
@(
    [pscustomobject]@{ ComputerName = 'srv-iis2016.contoso.local' }
    [pscustomobject]@{ ComputerName = 'srv-iis2019.contoso.local' }
) | Export-Csv -LiteralPath 'C:\Scripts\servidores.csv' -NoTypeInformation -Encoding UTF8
```

### 11.2 Verificación de todos los destinos

```powershell
$resultados = & 'C:\Scripts\TestRotate-IISMachineKey.ps1' -CsvPath 'C:\Scripts\servidores.csv' `
    -Authentication Kerberos -OutputCsv 'C:\Scripts\verificacion.csv'

$resultados | Select-Object ComputerName, Status, Detail
```

### 11.3 Rotación con credencial y HTTPS

**Operación real. Confirma el lote una vez y procesa solo destinos que superen requisitos.**

```powershell
$credencial = Get-Credential
$resultados = & 'C:\Scripts\TestRotate-IISMachineKey.ps1' -CsvPath 'C:\Scripts\servidores.csv' `
    -Credential $credencial -UseSSL -RotateKeys -KeyMode Remove `
    -OutputCsv 'C:\Scripts\rotacion.csv'
```

El certificado y listener HTTPS deben estar correctamente configurados. Usar `-UseSSL` no los aprovisiona.

### 11.4 Revisar detalles del lote

```powershell
$resultados | Select-Object ComputerName, Status, Detail, Backup, Evidence

$resultados | Where-Object { $_.Status -in 'BLOCKED', 'FAILED', 'ERROR' } |
    Select-Object ComputerName, Status, Detail

foreach ($r in $resultados) {
    $r.ComputerName
    $r.Verification.Checks | Where-Object { -not $_.Met } | Format-Table -Wrap
}
```

Retenga `$resultados` si necesita detalle: el CSV contiene un resumen, no toda la evidencia.

### 11.5 Comportamiento del lote

- Secuencial, sin paralelismo ni reintentos automáticos.
- Crea y cierra una sesión por destino; no reutiliza automáticamente `$session`.
- Endpoint `Microsoft.PowerShell`.
- Configura `OpenTimeout` a 30 000 ms y `OperationTimeout` a 180 000 ms. Este último no equivale a un límite total de duración de la rotación.
- Envía el contenido del script; no instala una copia persistente en el destino.
- No recurre a ejecución local si falla un destino.
- Un fallo de conexión/ejecución se registra por servidor y los demás continúan.
- Una desconexión puede dejar resultado remoto incierto; no reintente a ciegas.
- Usa `PassThru`: **no crea logs JSONL individuales ni escribe UDF en los destinos**.
- Los respaldos y evidencia de rotaciones sí se crean en cada destino.
- `OutputCsv` se guarda en el iniciador y puede reemplazar un reporte existente. No puede ser la ruta de entrada ni la del propio script.
- Sin `OutputCsv`, no se persiste un resumen automáticamente.

### 11.6 Columnas del reporte

| Columna | Contenido |
|---|---|
| `ComputerName` | Destino solicitado. |
| `Status`, `Detail` | Estado y explicación. |
| `Gate` | Build y perfil aplicado. |
| `KeyMode` | Modo solicitado. |
| `Backup` | Directorio remoto de respaldos, si se creó. |
| `Evidence` | Ruta remota del manifiesto, si se generó. |
| `OS`, `Profile`, `Build` | Identificación del destino, cuando está disponible. |
| `FailedChecks` | Nombres de checks fallidos, separados por `; `. |

`FailedChecks` puede estar vacío ante un `ERROR` de conexión o ante bloqueo de inventario posterior a los checks. **Siempre revise también Status y Detail.**

## 12. Respaldos y evidencia de originales

En un servidor con `ProgramData = C:\ProgramData`:

```text
C:\ProgramData\IISKeyRotate\
    Logs\
        <fecha-hora>-<guid>.jsonl
    Runs\
        <fecha-hora>-<guid>\
            1-C__inetpub_wwwroot_web.config
            2-<ruta-original-normalizada>
            Evidence\
                config-1.dpapi
                config-2.dpapi
                registry-originals.dpapi
                manifest.json
```

La ruta real usa `$env:ProgramData`. El nombre del run se compone de fecha/hora local `yyyyMMdd-HHmmss` más GUID.

### Archivos y propiedades

| Elemento | Contenido / uso |
|---|---|
| Copias de configuración en la raíz del run | Contenido completo original; pueden contener secretos en texto claro. |
| `config-N.dpapi` | Copia cifrada de cada configuración respaldada. |
| `registry-originals.dpapi` | Serialización cifrada de valores capturados: raíz, vista, ruta, SID, nombre, tipo y valor original. |
| `manifest.json` | Metadatos de ejecución, archivos, hashes y ubicaciones/tipos de registro; no incluye valores originales de llaves. |
| Resultado `BackupFiles` | `SourcePath`, `BackupPath` y `SHA256` por copia verificada. |

La comparación SHA-256 verifica igualdad de contenido, no sustituye una firma digital ni protege frente a un administrador que pueda modificar ambos archivos.

### Restricciones y recuperación

- DPAPI usa ámbito `LocalMachine`; la recuperación prevista requiere el servidor original y su material de protección.
- No suponga que únicamente el usuario ejecutor puede descifrar: los permisos de acceso al archivo son esenciales.
- Copiar los `.dpapi` a otra máquina no garantiza poder recuperarlos.
- Conserve el run completo y un respaldo adecuado del servidor.
- El script comprueba que las carpetas no sean puntos de reanálisis, tengan herencia deshabilitada y propietario aceptado.
- Solo admite entradas `Allow` para Administradores (`S-1-5-32-544`) y SYSTEM (`S-1-5-18`), con los permisos requeridos de control total.
- El propietario puede ser Administradores, SYSTEM o el usuario actual; esto no autoriza una entrada `Allow` adicional para ese usuario.
- Una entrada explícita para un usuario de dominio es rechazada aunque pertenezca a Administradores.
- Las carpetas existentes se validan; no se corrigen silenciosamente.
- Las copias no son una exportación completa de IIS, de sus permisos NTFS, de todos los perfiles ni del estado del sistema.

Los respaldos solo se crean después de requisitos e inventario satisfactorios y autorización de rotación. Un run incompleto puede quedar en disco si hubo fallo posterior.

## 13. Log individual

### Ubicación y contenido

```text
%ProgramData%\IISKeyRotate\Logs\<yyyyMMdd-HHmmss>-<guid>.jsonl
```

Cada línea es un objeto JSON independiente:

```json
{"TimestampUTC":"2026-12-31T12:00:00.0000000Z","ComputerName":"srv-iis2016","Action":"VERIFY_START","Detail":"rotation requested: False; key mode: Remove"}
```

`TimestampUTC` está en UTC; no necesariamente coincide con la hora local del nombre del archivo. Escapes como `\u003e` representan caracteres JSON válidos: `\u003e=` equivale a `>=`.

### Acciones principales

| Action | Interpretación |
|---|---|
| `RUN_START` | Inicio con indicación de autorización de rotación. |
| `VERIFY_START` | Inicio de verificaciones. |
| `VERIFY_CHECK` | Nombre, resultado y detalle de cada check ejecutado. |
| `WEB_CONFIG_BACKUP` | Copia verificada: origen, destino y SHA-256. |
| `IIS_STOP_REQUESTED` | Se va a intentar detener IIS. |
| `IIS_STOPPED` | La parada devolvió éxito. |
| `EVIDENCE_READY` | Evidencia y manifiesto guardados. |
| `CONFIG_UPDATED` | Se guardó la modificación de un archivo. |
| `AUTOGEN_RESULT` | Resultado reportado para eliminación de llaves por pool. |
| `IIS_START_RESULT` | Código de arranque y servicios que no quedaron activos. |
| `RESULT_<estado>` | Resultado final, por ejemplo `RESULT_BLOCKED` o `RESULT_DONE`. |
| `RESULT_ERROR` | Error capturado en el flujo principal, si pudo escribirse. |

El log no es una transcripción completa ni registra los valores de llaves/contraseñas. Contiene metadatos de infraestructura y debe tratarse como información operativa restringida.

Un fallo de escritura se informa y puede abortar el flujo. Si falla la preparación, puede no existir ningún log. Si el log falla al final, no asuma que no hubo cambios.

### Leer el log más reciente

Ejecute en el servidor correspondiente con permisos suficientes:

```powershell
$ultimo = Get-ChildItem -LiteralPath "$env:ProgramData\IISKeyRotate\Logs" -Filter '*.jsonl' -File |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1

if ($null -eq $ultimo) { throw 'No se encontró un log individual.' }

Get-Content -LiteralPath $ultimo.FullName |
    ForEach-Object { $_ | ConvertFrom-Json } |
    Format-Table TimestampUTC, ComputerName, Action, Detail -Wrap
```

Si hubo ejecuciones simultáneas, use la ruta exacta impresa como `Action log`, no el archivo más reciente por suposición.

## 14. Resultados y códigos de salida

### 14.1 Estados

| Status | Código individual normal | Significado y acción |
|---|---:|---|
| `DONE` | 0 | No se reportó error de rotación. Verificar IIS y aplicaciones; no equivale a certificación funcional. |
| `ALREADY_DONE` | 0 | Un marcador previo impidió repetir. Esta ejecución no realizó otra rotación. |
| `FAILED` | 1 | Falló una etapa de rotación/preparación. Puede haber cambios parciales; revisar detalle y evidencia. |
| `BLOCKED` | 2 | Requisitos incumplidos o inventario incompleto. No se inició la mutación de llaves. |
| `OUT_OF_SCOPE` | 3 | Servicio IIS no disponible en la comprobación correspondiente o SharePoint detectado, tras superar la fase previa. |
| `ERROR` | 4 | Excepción de lectura, log, permisos, remoting u otra operación. Puede ocurrir antes o después de cambios; revisar contexto. |
| `REPORT_ONLY` | 6 | Verificación e inventario permitieron llegar al modo diagnóstico; no se solicitó rotar. No es fallo por sí mismo. |

Si IIS no se detecta ya en el registro, el resultado puede ser `BLOCKED` por `IISInstalled`, en vez de `OUT_OF_SCOPE`.

La validación de parámetros y los errores de sintaxis anteriores a ejecutar el cuerpo del script no necesariamente siguen esta tabla.

### 14.2 Diferencias entre modalidades

- **Individual normal desde archivo:** el script ejecuta `exit` con el código de la tabla.
- **PassThru:** devuelve un objeto y retorna; evalúe `Status`, no espere ese `exit`.
- **CSV:** no agrega todos los resultados en un código de éxito/fallo global; revise cada `Status`. Errores generales de preparación pueden terminar con código 4.
- **WhatIf o confirmación rechazada:** retorna anticipadamente, sin un resultado normal de verificación.
- **Contenido ejecutado como ScriptBlock remoto:** no use el código de proceso como sustituto del texto/objeto devuelto.

Para automatización con código de proceso independiente:

```powershell
$env:Force = 'false'
$env:ResultUDF = ''
& "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile `
    -File 'C:\Scripts\TestRotate-IISMachineKey.ps1' -KeyMode Remove
$codigo = $LASTEXITCODE
"Código de salida: $codigo"
```

El ejemplo solo verifica y limpia previamente las variables heredadas relevantes. En Windows PowerShell 5.1 no se usa `-Force:$false` como argumento de `powershell.exe -File`: las opciones de tipo switch no admiten ese paso explícito de booleanos como una invocación interna normal.

### 14.3 Campos del objeto individual

| Campo | Descripción |
|---|---|
| `ComputerName` | Servidor ejecutor. |
| `Status`, `Detail`, `Gate`, `KeyMode` | Estado, explicación, perfil/build y modo. |
| `Items` | Hallazgos de configuración: `explicit`, `password`, `encrypted`, `unreadable`. |
| `Pools` | Pools, identidad, SID, cantidad observada y resultado de eliminación. |
| `Backup`, `BackupFiles`, `Evidence`, `LogPath` | Ubicaciones y metadatos de archivos generados, cuando correspondan. |
| `Verification.Summary` | OS, build, perfil, Release, mínimo de v4 e información de IIS. |
| `Verification.Checks` | Check, `Met` y detalle. |
| `Verification.NetResults` | Versiones instaladas, mínimos MSRC/VEX y comparaciones. |
| `Verification.Reboot` | Cuatro indicadores y último arranque. |
| `Verification.Packages` | Inventario informativo de paquetes filtrados. |

Objetos generados por errores de comunicación pueden tener menos campos. Una ruta `Backup` existente no implica que todos los respaldos o el manifiesto estén completos.

## 15. Solución de problemas

| Mensaje o resultado | Interpretación | Acción recomendada |
|---|---|---|
| `Unexpected token '-CsvPath'` | Se escribió una ruta entre comillas sin operador de llamada. | Anteponer `&` al comando. El error de sintaxis no ejecutó la rotación. |
| `WindowsBaseline` | Build inferior a la política o perfil desconocido. | Revisar OS/build y actualizar por el proceso aprobado. No basta con pasar checks de DLL. |
| `NETConfiguration` | Release no admitido o .NET 3.5 no instalado. | Revisar componentes y compatibilidad; no habilitarlos sin aprobación. |
| `Framework\v2...; Framework64\v2...` | Ambas copias v2 no cumplen el mínimo. | Revisar versiones y OS en `NetResults` o log; aplicar actualizaciones admitidas. |
| Server 2016 `8990` bloqueado por VEX `9077` | Copia anterior a la corrección del perfil. | Usar la versión 1.3 actualizada; no modificar DLL manualmente. |
| `Framework...\v4...` | Copia v4 inferior al mínimo según Release. | Revisar actualización .NET correspondiente a la versión instalada. |
| `NoPendingReboot` | Una de las cuatro señales está activa. | Revisar `Verification.Reboot`, instalaciones y reinicio autorizado. |
| `configuration or pool key inventory is incomplete` | XML ilegible/cifrado detectado, cuenta no resuelta o error de lectura de llaves. | Revisar `Items` y `Pools`; resolver la causa, no forzar. |
| `Rotation directory grants access to an unauthorized account` | Hay una entrada Allow distinta de Administradores o SYSTEM. | Inspeccionar ACL de raíz/logs/runs; corregir solo con aprobación y sin perder archivos. |
| `ownership or inheritance is not trusted` | Herencia habilitada o propietario no admitido. | Revisar propietario/herencia de la carpeta específica. |
| `lacks a required administrator or SYSTEM grant` | Falta una concesión requerida. | Revisar permisos efectivos y entradas de Administradores/SYSTEM. |
| Error al crear log existente | `LogPath` apunta a un archivo ya creado. | Usar nombre nuevo y directorio privado válido. |
| `backup does not match its source` | El contenido cambió durante respaldo o la copia no coincide. | Investigar despliegues/escrituras concurrentes; no continuar a ciegas. |
| `configuration changed after its original snapshot` | Cambió un archivo antes de modificarlo. | Detener concurrencia de despliegues y evaluar cambios parciales de esa ejecución. |
| `iisreset /stop failed` | La parada no devolvió éxito. | Revisar servicios y eventos. Se intenta arrancar; no asumir recuperación. |
| `IIS restart requires review` | Error de arranque o servicios previos que no quedaron Running. | Revisar IIS y aplicaciones inmediatamente. |
| `could not clear every auto-generated key` | Falló al menos una eliminación. | Revisar pools, permisos y estado parcial; no repetir automáticamente. |
| `ALREADY_DONE` | Marcador de rotación existente. | No usar Force hasta confirmar que realmente se desea otra rotación. |
| Error WinRM, DNS o autenticación | No se pudo establecer/usar sesión. | Validar conectividad, endpoint, cuenta y HTTPS/Kerberos según políticas. |
| Un resultado ERROR por desconexión | Se perdió certeza del estado remoto. | Inspeccionar servidor, servicios y archivos antes de reintentar. |

### Inspeccionar permisos sin modificarlos

```powershell
$root = Join-Path $env:ProgramData 'IISKeyRotate'
foreach ($ruta in @($root, "$root\Logs", "$root\Runs")) {
    if (Test-Path -LiteralPath $ruta) {
        $acl = Get-Acl -LiteralPath $ruta -ErrorAction Stop
        $ruta
        $acl | Select-Object Owner, AreAccessRulesProtected
        $acl.Access | Format-Table IdentityReference, FileSystemRights, AccessControlType, IsInherited
    }
}
```

No resuelva un error de ACL desactivando la validación ni utilizando `PassThru` para evitar la creación del log.

## 16. Recuperación, riesgos y límites

### Riesgos operativos

- Interrupción global de IIS y posible impacto en servicios relacionados.
- Invalidación de autenticación, sesiones, ViewState u otros artefactos protegidos.
- Datos cifrados con llaves anteriores que pueden quedar inaccesibles.
- Inconsistencia entre nodos de una granja si se ejecuta independientemente.
- Configuraciones compartidas por ruta de red: acceso remoto sujeto a credenciales/delegación y coordinación con otros consumidores.
- Errores después del primer cambio pueden dejar modificaciones parciales.
- Despliegues simultáneos pueden invalidar las comparaciones de respaldo.
- Una sesión remota perdida no equivale a cancelación confirmada de la operación.
- Los backups de configuración pueden contener otros secretos en texto claro.

### Cobertura de inventario

Se incluyen los `web.config` existentes en las raíces físicas de directorios virtuales declarados en `applicationHost.config` y los globales de los runtimes enumerados. No se inspeccionan recursivamente subdirectorios ni se reconstruye toda la configuración efectiva.

En diagnóstico, los conteos de llaves autogeneradas pueden no incluir perfiles de usuario no cargados. Durante captura/eliminación se intenta cargar perfiles disponibles según las reglas implementadas. La ausencia de una ubicación no garantiza que la aplicación no use llaves en otro sitio.

No hay bloqueo global que impida dos ejecuciones concurrentes: opere una ejecución de rotación a la vez por servidor y coordine despliegues.

### Preparar una recuperación manual

1. Mantener el servidor original y sus respaldos de sistema recuperables.
2. Preservar el directorio completo del run y el log exacto.
3. Identificar con `BackupFiles`/manifiesto qué copia corresponde a cada archivo.
4. Determinar qué etapas realmente terminaron; no inferirlo solo del último mensaje.
5. Coordinar con el propietario de la aplicación si se requiere restaurar configuraciones, llaves o estado.
6. Probar el procedimiento en un entorno controlado, incluyendo vistas de registro y tipos de valores.
7. Validar IIS, autenticación, funcionalidades dependientes y compatibilidad de datos tras recuperar.

**No existe un parámetro de rollback, restauración o descifrado en este script.** Restaurar solo `web.config` puede ser insuficiente si también se eliminaron llaves de registro. No importe valores ni sobrescriba configuraciones sin analizar el estado de la aplicación.

## 17. Lista de comprobación de operación

### Antes

- [ ] Confirmar archivo y versión que realmente se ejecutarán, también si se renombró.
- [ ] Validar Windows PowerShell 5.1, elevación y endpoint.
- [ ] Identificar aplicaciones, pools, granjas y rutas compartidas afectadas.
- [ ] Obtener aprobación y ventana de mantenimiento.
- [ ] Confirmar respaldo de servidor y recuperación probada.
- [ ] Verificar espacio y permisos de las carpetas.
- [ ] Evitar ejecuciones y despliegues concurrentes.
- [ ] Ejecutar sin `RotateKeys` y revisar todos los detalles disponibles.
- [ ] Resolver reinicios pendientes sin borrar indicadores arbitrariamente.
- [ ] Elegir Remove/Replace según requisitos reales de las aplicaciones.

### Durante

- [ ] Autorizar explícitamente con `RotateKeys`.
- [ ] Suprimir confirmación solo si la operación ya fue autorizada.
- [ ] No asumir éxito de todos los destinos porque el CSV terminó.
- [ ] No repetir ante desconexiones sin inspeccionar el servidor.

### Después

- [ ] Revisar Status y Detail por destino.
- [ ] Confirmar servicios y aplicaciones operativas.
- [ ] Probar autenticación y funciones dependientes de llaves.
- [ ] Confirmar respaldos, manifiesto y logs cuando correspondan.
- [ ] Conservar evidencia bajo política de acceso y retención.
- [ ] Investigar FAILED/ERROR antes de cualquier reejecución.

## 18. Referencia técnica y fuentes

### Funciones principales

| Función | Responsabilidad |
|---|---|
| `Get-ServerProfile` | Umbrales por build. |
| `Get-RotationVerification` | Checks Windows/IIS/.NET/reinicio e inventario de paquetes. |
| `Get-ConfigFile`, `Get-KeyInventory` | Descubrimiento limitado de configuraciones y hallazgos. |
| `Get-AppPoolAccount` | Identificación de pools y SID. |
| `Invoke-AutoGenKey`, `Invoke-AutoGenValue` | Conteo, captura y eliminación en registro. |
| `New-ProtectedRotationDirectory`, `Assert-ProtectedRotationDirectory` | Preparación y validación de carpetas. |
| `Save-ConfigurationEvidence`, `Save-RegistryEvidence`, `Save-EvidenceManifest` | Evidencia y manifiesto. |
| `Protect-RotationEvidence`, `Get-EvidenceHash` | DPAPI y hashes de contenido. |
| `Initialize-RotationLog`, `Write-RotationLog` | Creación y escritura de JSONL. |
| `Invoke-Rotation` | Orquestación individual y recuperación de arranque intentada. |
| `Invoke-RotationBatch` | Validación de CSV, sesiones y resumen. |
| `Set-RotationMarker` | Registro de una rotación sin error reportado. |
| `Get-ResultLine`, `Show-Result` | Presentación del resultado individual. |

### Fuentes citadas por el script

- [Matriz de actualizaciones .NET Framework de diciembre de 2026](https://learn.microsoft.com/dotnet/framework/release-notes/2026/12-08-december-cumulative-update).
- [Identificar versiones de .NET Framework instaladas](https://learn.microsoft.com/dotnet/framework/install/how-to-determine-which-versions-are-installed).
- [KB5134786 para Windows Server 2016](https://support.microsoft.com/kb/5134786).
- [Listado oficial de archivos de KB5134786](https://go.microsoft.com/fwlink/?LinkId=2391715).
- [Referencia MSRC de Windows citada por el script](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705).

Las fuentes ayudan a revisar los umbrales, pero el script no las consulta en cada ejecución. Cambios futuros de política, soporte o parches requieren revisión explícita del código y de esta documentación.
