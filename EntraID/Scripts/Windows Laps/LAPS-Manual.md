# Manual de instalación y operación de LAPS Backup

## 1. Objetivo y alcance

[LAPS.ps1](./LAPS.ps1) respalda en Azure Key Vault las contraseñas de administrador local administradas por LAPS y almacenadas en Active Directory (AD).

El script:

- Consulta los equipos habilitados del ámbito definido en `ADSearchBase`, incluidos sus descendientes.
- Lee una variante LAPS por configuración.
- Guarda la contraseña como valor de un secreto y agrega metadatos del equipo y del respaldo.
- Permite ejecutar respaldos manuales o mediante una tarea diaria.

**No instala LAPS en los equipos, no cambia contraseñas, no restaura contraseñas en AD y no configura sus políticas de rotación.**

### Variantes compatibles

| Variante | `LapsAttribute` | Atributo de expiración consultado |
|---|---|---|
| Legacy LAPS, predeterminada | `ms-Mcs-AdmPwd` | `ms-Mcs-AdmPwdExpirationTime` |
| Windows LAPS sin cifrado | `msLAPS-Password` | `msLAPS-PasswordExpirationTime` |

`msLAPS-EncryptedPassword` no está soportado. No desactive el cifrado de una implementación existente para utilizar este script.

## 2. Cómo funciona

### Modo Setup: instalación o reconfiguración

Es un asistente interactivo que debe ejecutarse como administrador en el servidor que realizará los respaldos. **Por defecto requiere un JSON existente con los recursos ya preparados:** no inicia sesión en Azure, no consulta ni modifica recursos, credenciales de aplicación o roles, y no prueba lectura LAPS con el instalador. Comprueba el certificado local cuando corresponde y ofrece configurar la tarea usando los datos del JSON.

El aprovisionamiento anterior se conserva exclusivamente mediante `-ConfigureAzureResources`: requiere autenticación interactiva y permisos para consultar o administrar Azure y Entra ID.

| Ejecución | Autenticación en Azure | Operaciones |
|---|---|---|
| `-Mode Setup` | No inicia sesión con el instalador | Lee el JSON y el certificado local; permite configurar la tarea |
| `-Mode Setup -ConfigureAzureResources` | Interactiva con una cuenta autorizada | Consulta, crea o reutiliza recursos y configura credenciales y permisos, previa confirmación |
| `-Mode Backup` | No interactiva con la identidad del JSON | Lee LAPS de AD y escribe secretos en el vault existente |

**Que los recursos existan evita tener que aprovisionarlos, pero no elimina la autenticación del respaldo.** Esta se realiza mediante el certificado de la aplicación o la identidad administrada, no mediante la sesión Azure del instalador. La prueba opcional de la tarea también ejecuta esa autenticación.

**Guardar el JSON o crear la tarea no demuestra que el respaldo funcione.** La comprobación final debe realizarse con la cuenta real de la tarea.

### Modo Backup: operación

Es no interactivo: carga el JSON, autentica en Azure, consulta AD, escribe los secretos y registra el resultado. No instala módulos ni solicita credenciales.

### Identidades utilizadas

| Identidad | Función |
|---|---|
| Usuario que ejecuta Setup | Configuración local e instalación; solo administra Azure con `-ConfigureAzureResources` |
| Cuenta de servicio AD de la tarea | Lectura de contraseñas LAPS en AD y acceso a los archivos locales |
| Service Principal con certificado | Autenticación en Azure y escritura en Key Vault |

La cuenta de servicio AD **no es** el App Registration. La primera accede a AD; la aplicación y su certificado permiten acceder a Azure.

## 3. Requisitos previos

### Servidor de respaldo

- Windows con Windows PowerShell 5.1. La tarea utiliza el `powershell.exe` de Windows.
- Conectividad y resolución de nombres hacia AD y hacia los servicios de autenticación de Azure y Key Vault.
- Acceso de red permitido por las reglas del vault; si utiliza un endpoint privado, el servidor debe tener conectividad y resolución DNS adecuadas.
- Módulo `ActiveDirectory` de RSAT instalado previamente.
- Módulos `Az.Accounts` y `Az.KeyVault` disponibles para la cuenta de ejecución.
- Módulo `Az.Resources` adicional solo para Setup con `-ConfigureAzureResources`.
- Carpeta del script y carpeta de destino del JSON existentes.
- Carpeta del Programador de tareas existente si no se utiliza la raíz `\`.

Setup ofrece instalar los módulos Az faltantes en la ubicación compartida de Windows PowerShell con `Scope AllUsers`. Tenerlos instalados solo para el usuario administrador no garantiza que estén disponibles para la cuenta de servicio.

Puede comprobar los módulos disponibles sin ejecutar el respaldo:

```powershell
Get-Module -ListAvailable -Name ActiveDirectory, Az.Accounts, Az.KeyVault, Az.Resources |
    Select-Object Name, Version, ModuleBase
```

### Active Directory y cuenta de servicio

- La OU, los atributos de la variante seleccionada y la cuenta de servicio deben existir.
- La cuenta debe tener permisos delegados para leer las contraseñas LAPS y su expiración en los equipos correspondientes.
- Debe disponer del derecho **Iniciar sesión como trabajo por lotes**, sin una denegación efectiva por política.
- Debe poder leer el script y el JSON, acceder a la clave privada del certificado y escribir en el log.
- Los permisos de recorrido de las carpetas también deben permitir el acceso.

Setup no crea cuentas AD, no delega lectura de contraseñas LAPS y no modifica las GPO. Solicite estas acciones al administrador de AD.

**Cuenta normal:** use `CONTOSO\svc-laps`. Setup solicitará su contraseña y la entregará al Programador de tareas; no la guarda en el JSON.

**gMSA:** use `CONTOSO\gmsa-laps$`. Debe estar preparada para su uso en ese host; Setup comprueba `Test-ADServiceAccount` y no solicita una contraseña manual. No crea ni instala automáticamente la gMSA.

Setup resuelve la cuenta en el dominio indicado y pasa su `DistinguishedName` a la prueba local. Si esta devuelve un error, no registra la tarea y conserva el mensaje original con contexto. Para comprobarla de forma independiente, ejecute en el servidor de respaldo:

```powershell
Import-Module ActiveDirectory
$gmsa = Get-ADServiceAccount -Identity 'gmsa-laps$' -Server 'contoso.com' -Properties PrincipalsAllowedToRetrieveManagedPassword
$gmsa | Select-Object Name, DistinguishedName, PrincipalsAllowedToRetrieveManagedPassword
Test-ADServiceAccount -Identity $gmsa.DistinguishedName
```

Sustituya cuenta y dominio por los reales. El resultado debe ser `True`. Si es `False` o genera un error, solicite revisar autorización del host, instalación local de la cuenta y conectividad AD; no cambie el JSON para quitar el `$` ni omita la validación.

### Azure y Microsoft Entra ID

- Tenant y suscripción existentes.
- Setup local no requiere permisos Azure del instalador. Solo `-ConfigureAzureResources` requiere permisos para consultar o administrar recursos, credenciales de aplicación y asignaciones RBAC.
- Key Vault con autorización **Azure RBAC**. El script no convierte un vault existente basado en políticas de acceso.
- Service Principal autorizado mediante el rol **Key Vault Secrets Officer** en el vault.
- Para `ServicePrincipalCertificate`: certificado local vigente con clave privada, asociado previamente al App Registration.
- Para `ManagedIdentity`: identidad administrada de sistema habilitada en la VM Azure y autorizada en el vault; no requiere aplicación ni certificado.

Setup local confía en los recursos indicados en el JSON y no comprueba su configuración remota. La autenticación y escritura se comprueban al ejecutar un respaldo real con la identidad configurada.

Con `-ConfigureAzureResources` se pueden crear o reutilizar estos recursos. La creación de un vault configura retención de eliminación temporal de 90 días y protección contra purga.

## 4. Archivos y datos que debe preparar

| Archivo | Uso |
|---|---|
| [LAPS.ps1](./LAPS.ps1) | Script de instalación y respaldo |
| [laps-backup-config.example.json](./laps-backup-config.example.json) | Plantilla con datos ficticios; no es una configuración operativa |
| `laps-backup-config.json` | JSON existente que consume Setup local; el aprovisionamiento puede generarlo |
| `laps-backup.log` | Log acumulado, siempre junto al script |

Proteja la carpeta frente a modificaciones no autorizadas. El JSON no contiene contraseñas, pero sí controla el destino y el ámbito del respaldo.

Antes de comenzar, tenga disponibles:

| Dato | Ejemplo ficticio |
|---|---|
| Tenant ID | GUID del tenant de Entra |
| Subscription ID | GUID de la suscripción del vault |
| Resource Group | `rg-laps-produccion` |
| Región, como referencia; necesaria al aprovisionar recursos nuevos | `eastus` |
| Key Vault | `kv-laps-ejemplo` |
| Application (client) ID existente | GUID del App Registration |
| OU base | `OU=Equipos,DC=contoso,DC=com` |
| Variante | `ms-Mcs-AdmPwd` para Legacy |
| Prefijo de secretos | `LAPS-` |
| Thumbprint, si reutiliza certificado | Huella del certificado local con clave privada |
| Cuenta AD | `CONTOSO\svc-laps` o `CONTOSO\gmsa-laps$` |
| Tarea: nombre, carpeta y hora | `LAPS-Backup`, `\`, `03:00` |

No confunda el **Application (client) ID**, el **Object ID de la aplicación** y el **Object ID del Service Principal**. Setup local usa el client ID del JSON sin consultar Entra ID. Los Object ID son referencias y no son necesarios para configurar localmente la tarea.

## 5. Instalación con recursos existentes

Este procedimiento corresponde al escenario donde el Key Vault, el App Registration y la cuenta de servicio AD ya están preparados.

**Es el flujo recomendado si su usuario no tiene permisos de administración o consulta en Azure.** No agregue `-ConfigureAzureResources`. Sí necesita ejecutar la configuración local como administrador de Windows.

### Guía rápida: crear la tarea con recursos Azure ya preparados

1. **Prepare el JSON con los datos reales.** Para autenticación con certificado, incluya:
   - `TenantId`, `SubscriptionId`, `AppId` y `KeyVaultName`.
   - `AuthMethod`: `"ServicePrincipalCertificate"`.
   - `CertThumbprint`: huella del certificado ya asociado a la aplicación.
   - `CertStoreLocation`: `"Cert:\\LocalMachine\\My"` en el JSON.
   - `ADSearchBase`, `LapsAttribute` y `SecretNamePrefix`.

   El certificado debe estar instalado en el servidor de respaldo, vigente y **con clave privada**.

2. **Abra Windows PowerShell como administrador** y ejecute, ajustando las rutas:

   ```powershell
   powershell.exe -NoProfile -File "C:\LAPS\LAPS.ps1" -Mode Setup -ConfigFile "C:\LAPS\laps-backup-config.json"
   ```

   **No agregue `-ConfigureAzureResources` ni `-CreateSelfSignedCertificate`.** Este comando no solicita iniciar sesión en Azure con su usuario.

3. **Configure la tarea en el asistente:**
   - Responda `s` a configurar la tarea.
   - Indique el nombre, por ejemplo `LAPS-Backup`; la carpeta existente, por ejemplo `\`; y la hora, por ejemplo `03:00`.
   - Indique la cuenta AD: `DOMINIO\svc-laps` o `DOMINIO\gmsa-laps$`.
   - Decida si desea ejecutar la prueba y confirme crear o actualizar la tarea.
   - Introduzca la contraseña si es una cuenta normal; para gMSA no se solicita.
   - Autorice los permisos locales si desea que el script conceda acceso a los archivos, al log y a la clave privada; de lo contrario, prepárelos manualmente.

La prueba opcional ejecuta **un respaldo real con la cuenta de la tarea**. Esa cuenta necesita lectura LAPS en AD y acceso a la clave privada; la aplicación necesita permisos para escribir secretos en Key Vault. Responda `n` a la prueba si solo desea crear la tarea sin ejecutar el respaldo en ese momento.

### 5.1 Iniciar el asistente

Prepare primero el JSON existente con los datos reales. Si aún no tiene uno, copie [laps-backup-config.example.json](./laps-backup-config.example.json) con otro nombre y edite la copia. No sobrescriba una configuración operativa con la plantilla.

Abra **Windows PowerShell como administrador** en el servidor de respaldo y ejecute:

```powershell
powershell.exe -NoProfile -File "C:\temp\LAPS.ps1" -Mode Setup -ConfigFile "C:\temp\laps-backup-config.json"
```

Las rutas `C:\temp` de este manual son ejemplos; ajústelas a la carpeta donde instaló el script y guardó el JSON. No utilice `-NonInteractive` para Setup.

Con certificado, incluya `TenantId`, `AppId`, `CertThumbprint` y `CertStoreLocation`, además de los datos del respaldo. Setup utiliza el almacén del JSON, no el parámetro `-CertificateStoreLocation`. Con `AuthMethod="ManagedIdentity"` no requiere certificado y conserva ese método.

### 5.2 Responder las preguntas

| Paso | Qué indicar o confirmar |
|---|---|
| JSON existente | Se carga directamente; no pregunta tenant, suscripción ni recursos |
| Certificado local | Comprueba existencia, clave privada y vigencia; no consulta su registro en Entra ID |
| Dependencias | Autorizar la instalación de módulos Az faltantes, si corresponde; no requiere `Az.Resources` |
| Configurar tarea | Responder `s` y proporcionar nombre, carpeta existente, hora y cuenta de servicio |
| Ejecutar prueba | Responder `s` cuando quiera realizar un respaldo real con la cuenta de la tarea |
| Crear o actualizar tarea | Confirmar la operación sobre la tarea seleccionada |
| Cuenta normal | Introducir su contraseña en el campo seguro cuando se solicite |
| Permisos locales | Autorizar la lectura del script, JSON y clave privada, y la escritura del log; o prepararlos manualmente |

Los valores entre corchetes son los predeterminados que se aceptan al presionar Enter. Los datos `Task*` del JSON se ofrecen como valores iniciales. Al configurar la tarea se guardan esos datos; se conservan los identificadores de recursos y el método de autenticación.

Configurar o actualizar la tarea no inicia sesión en Azure. Responda `n` a la prueba si solo desea dejarla preparada. Si también rechaza configurar la tarea, el JSON no se reescribe y ninguna tarea se modifica.

La prueba opcional ejecuta Backup con la identidad de la tarea, no con la cuenta Azure del instalador. La comprobación de gMSA, si corresponde, sí consulta AD para verificar que el host pueda utilizar esa cuenta; no prueba lectura de contraseñas LAPS con el instalador.

### 5.3 Consideraciones del certificado

- Para la tarea de servicio, utilice `Cert:\LocalMachine\My`.
- Un certificado existente debe estar vigente, tener clave privada y estar disponible en ese servidor.
- Un archivo `.cer` por sí solo no contiene la clave privada necesaria para autenticarse.
- Solo Setup con `-ConfigureAzureResources` crea o registra certificados nuevos.
- Autorizar la ACL de la clave permite usarla a la cuenta indicada; no delega permisos de AD.
- La ACL automática requiere una clave RSA persistente de equipo: CNG en `Crypto\Keys` o `Crypto\SystemKeys`, o CSP en `Crypto\RSA\MachineKeys`, bajo `%ProgramData%\Microsoft`. Se comprueba el archivo antes de modificar permisos. Un certificado en `LocalMachine\My` puede estar asociado a una clave de usuario; en ese caso importe el PFX con almacenamiento de clave de equipo. Para TPM/HSM, configure el acceso mediante las herramientas del proveedor.
- .NET puede devolver `RSACng` para una clave CSP heredada (por ejemplo, `Microsoft Strong Cryptographic Provider`). Por eso la búsqueda CNG también comprueba `Crypto\RSA\MachineKeys` usando el nombre único de la clave; no es necesario recrear el certificado por esa diferencia.
- Setup local rechaza `-CreateSelfSignedCertificate`; para conservar un certificado existente, indique sus datos en el JSON y omita ese parámetro.

Para seleccionar directamente la creación de un certificado nuevo:

```powershell
powershell.exe -NoProfile -File "C:\temp\LAPS.ps1" -Mode Setup -ConfigureAzureResources -ConfigFile "C:\temp\laps-backup-config.json" -CreateSelfSignedCertificate -CertificateSubject "CN=LAPS-Backup-Produccion"
```

Este comando sigue siendo interactivo. **No lo use en cada reconfiguración si desea conservar el certificado existente**, porque selecciona la creación de uno nuevo.

Para crear o administrar otros recursos con una cuenta autorizada:

```powershell
powershell.exe -NoProfile -File "C:\temp\LAPS.ps1" -Mode Setup -ConfigureAzureResources -ConfigFile "C:\temp\laps-backup-config.json"
```

Solo este flujo solicita inicio de sesión por código de dispositivo y confirma creación o reutilización de Resource Group, Key Vault, aplicación, Service Principal, credencial y rol RBAC.

### 5.4 Qué ocurre al cancelar

Puede cancelar con `Ctrl+C` o rechazar una operación. En Setup local no se crean recursos Azure; los cambios al JSON, a la tarea o a los permisos locales ya aplicados no se revierten automáticamente.

En el flujo con `-ConfigureAzureResources`, tampoco se revierten los recursos creados, certificados registrados o permisos Azure asignados.

Si falla la creación o validación de la tarea, el JSON puede haber quedado guardado. Revise el log y el estado real de los recursos antes de repetir Setup.

## 6. Parámetros de ejecución

| Parámetro | Uso |
|---|---|
| `-Mode Setup` | Configuración local como administrador con JSON existente, sin sesión Azure |
| `-ConfigureAzureResources` | Solo Setup: habilita aprovisionamiento y autenticación interactiva Azure |
| `-Mode Backup` | Respaldo no interactivo |
| `-ConfigFile` | JSON existente que Setup local y Backup leen; Setup local actualiza los datos de tarea y el aprovisionamiento puede generar el archivo |
| `-CreateSelfSignedCertificate` | Con `-ConfigureAzureResources`, selecciona crear un certificado nuevo |
| `-CertificateSubject` | Con aprovisionamiento, valor inicial del Subject para un certificado nuevo |
| `-CertificateStoreLocation` | Con aprovisionamiento, almacén del certificado; Setup local usa el JSON |

Sin `-ConfigFile`, se utiliza `laps-backup-config.json` junto al script, no en la carpeta actual de la consola. Backup utiliza los datos del certificado guardados en el JSON.

Para consultar la ayuda integrada:

```powershell
Get-Help "C:\temp\LAPS.ps1" -Full
```

## 7. Configuración JSON

Use [laps-backup-config.example.json](./laps-backup-config.example.json) como referencia de estructura. En JSON, las barras invertidas se duplican: `"CONTOSO\\svc-laps"` representa `CONTOSO\svc-laps` y `"\\"` representa `\`.

### Datos necesarios para Setup local

| Grupo | Propiedades |
|---|---|
| Siempre obligatorias y no vacías | `SubscriptionId`, `KeyVaultName`, `AuthMethod`, `ADSearchBase`, `LapsAttribute`, `SecretNamePrefix` |
| Adicionales con certificado | `TenantId`, `AppId`, `CertThumbprint`, `CertStoreLocation` |
| Opciones de tarea | `TaskName`, `TaskPath`, `TaskRunTime`, `TaskRunAs` |
| Referencias que no se consultan en Azure durante Setup local | `ResourceGroup`, `Location`, `KeyVaultUri`, `AppObjectId`, `ServicePrincipalObjectId`, `CreatedAt` |

`LapsAttribute` debe ser `ms-Mcs-AdmPwd` o `msLAPS-Password`. El prefijo solo admite letras ASCII, números y guiones.

Si faltan propiedades `Task*`, Setup ofrece `LAPS-Backup`, `\` y `03:00` para nombre, carpeta y hora; la cuenta debe proporcionarse. Los recursos y el ámbito del respaldo se editan directamente en el JSON: Setup local no los solicita ni descubre sus identificadores.

### Referencia de propiedades

| Propiedad | Significado |
|---|---|
| `SubscriptionId`, `TenantId` | Contexto de Azure y Entra |
| `ResourceGroup`, `Location` | Referencias de recursos; el aprovisionamiento las utiliza como valores iniciales |
| `KeyVaultName` | Nombre del vault utilizado por Backup |
| `KeyVaultUri` | URI registrada como referencia; Backup dirige las escrituras mediante `KeyVaultName` |
| `AppId` | Application (client) ID utilizado para autenticar |
| `AppObjectId`, `ServicePrincipalObjectId` | Referencias obtenidas durante el aprovisionamiento; Setup local no las consulta |
| `AuthMethod` | Método de autenticación de Azure |
| `CertThumbprint`, `CertStoreLocation` | Certificado local utilizado por Backup |
| `ADSearchBase` | DN de la OU o base de búsqueda |
| `LapsAttribute` | Variante de contraseña LAPS seleccionada |
| `SecretNamePrefix` | Prefijo del secreto, por defecto `LAPS-` |
| `TaskRunAs`, `TaskRunTime`, `TaskName`, `TaskPath` | Valores ofrecidos para configurar la tarea en Setup |
| `CreatedAt` | Marca de tiempo escrita al generar la configuración mediante aprovisionamiento |

**Editar las propiedades `Task*` no modifica una tarea ya registrada.** Repita Setup y confirme su actualización. Tampoco basta con cambiar `KeyVaultUri` para cambiar el destino del respaldo.

Setup local conserva `AuthMethod`. El aprovisionamiento con `-ConfigureAzureResources` lo configura como `ServicePrincipalCertificate`. Backup admite además:

- `ManagedIdentity`: identidad administrada de sistema de una VM Azure, habilitada y autorizada previamente en el vault. Requiere ajuste manual del JSON y conectividad hacia AD. Setup local conserva este método.
- `ServicePrincipal`: compatibilidad heredada con el secreto `LapsBackupSPSecret` mediante SecretManagement cuando no hay un thumbprint configurado. No es el flujo preparado por Setup ni el recomendado para una instalación nueva.

Setup local acepta `ServicePrincipal` solo si incluye los datos de un certificado existente; las configuraciones heredadas sin certificado siguen disponibles en Backup.

No agregue contraseñas ni claves privadas al JSON.

## 8. Ejecución y comprobación del respaldo

### Respaldo manual

```powershell
powershell.exe -NonInteractive -NoProfile -File "C:\temp\LAPS.ps1" -Mode Backup -ConfigFile "C:\temp\laps-backup-config.json"
$LASTEXITCODE
```

Este comando usa la identidad AD de quien lo ejecuta, **no la cuenta de la tarea**. Es una operación real: consulta contraseñas en AD y escribe secretos en Azure.

### Prueba con la cuenta real de la tarea

En una consola con permisos para administrar la tarea, use los nombres que eligió durante Setup:

```powershell
$taskName = "LAPS-Backup"
$taskPath = "\"

Get-ScheduledTask -TaskName $taskName -TaskPath $taskPath |
    Select-Object TaskName, TaskPath, State

Start-ScheduledTask -TaskName $taskName -TaskPath $taskPath
```

Espere a que termine desde el Programador de tareas y luego consulte:

```powershell
Get-ScheduledTaskInfo -TaskName $taskName -TaskPath $taskPath |
    Select-Object LastRunTime, LastTaskResult, NextRunTime

Get-Content -LiteralPath "C:\temp\laps-backup.log" -Tail 80
```

`Start-ScheduledTask` solo solicita el inicio: no espera a que termine. Verifique que `LastRunTime` corresponda a la nueva ejecución y que la tarea ya no esté ejecutándose antes de interpretar `LastTaskResult`; de lo contrario, podría estar viendo el resultado anterior.

### Criterios de aceptación

- La ejecución real de la tarea finaliza con `LastTaskResult = 0`.
- El log muestra un resumen con al menos un respaldo exitoso y cero fallidos.
- Se revisan los omitidos: el resultado cero no garantiza que todos los equipos tengan una contraseña visible.
- Los secretos esperados y sus fechas de respaldo aparecen en Key Vault.
- Una ejecución posterior programada confirma que no dependía de la sesión interactiva del instalador.

Un error de respaldo termina con código `1`. Si existe al menos un éxito y cero fallidos, la ejecución puede finalizar correctamente aunque haya equipos omitidos.

## 9. Qué se guarda en Key Vault

Para un equipo `PC-01` con prefijo `LAPS-`, el secreto será `LAPS-PC-01`. Los caracteres del nombre del equipo que no sean letras, números o guiones se sustituyen por guiones.

- **Valor:** contraseña LAPS, no el JSON completo de Windows LAPS.
- **Etiquetas:** `ComputerName`, `DistinguishedName`, `OperatingSystem`, `LapsExpiration`, `BackupTimestamp` y `Source`.
- **Versiones:** cada escritura genera una nueva versión, aunque la contraseña no haya cambiado.
- **Expiración:** si AD informa una fecha LAPS válida y distinta de cero, el secreto recibe esa fecha más un día. Si no hay fecha, no se establece `Expires`.

La fecha de rotación de AD no garantiza que se haya producido una rotación efectiva. La política de expiración del secreto debe evaluarse para el uso de recuperación previsto.

El script no elimina secretos de equipos retirados ni depura versiones antiguas. No conserva el nombre de la cuenta local del JSON de Windows LAPS como dato independiente; el operador debe conocer qué cuenta administra LAPS.

Para comprobar resultados, consulte primero los metadatos en el portal de Azure. Solo personal autorizado debe revelar una contraseña y siempre mediante el procedimiento de recuperación de su organización. El script no incluye una fase de restauración.

## 10. Características de la tarea programada

| Ajuste | Comportamiento |
|---|---|
| Frecuencia | Diaria a la hora indicada, según la hora local del servidor |
| Motor | Windows PowerShell con `-NonInteractive -NoProfile` |
| Identidad | Cuenta seleccionada, con privilegios limitados |
| Cuenta normal AD | Inicio de sesión con contraseña; no utiliza S4U |
| gMSA | Contraseña administrada por AD, sin entrada manual |
| Duración máxima | 30 minutos |
| Reinicio por fallo | Hasta 3 intentos con intervalo de 5 minutos |
| Red | Requiere disponibilidad de red |
| Inicio pendiente | `StartWhenAvailable` |
| Ejecuciones simultáneas de la misma tarea | Ignora una nueva instancia si ya se está ejecutando |

La prueba opcional de Setup espera hasta diez minutos; si no confirma finalización, la tarea puede seguir ejecutándose hasta su propio límite. Revise su estado antes de iniciarla otra vez.

Actualizar una tarea existente reemplaza su definición con estos ajustes. No seleccione una tarea ajena al respaldo. Evite ejecutar manualmente el script mientras la tarea esté activa: la restricción de instancias no bloquea procesos iniciados fuera de esa tarea.

## 11. Mantenimiento

### Cambiar horario, cuenta o rutas

Repita el comando de Setup con el mismo JSON. No necesita iniciar sesión en Azure. Confirme la actualización de la tarea.

Si mueve el script, ajuste también los permisos y la acción de la tarea. El log se escribirá junto a la nueva ubicación del script.

### Cambiar la contraseña de una cuenta AD normal

Actualice las credenciales de la tarea mediante Setup o el procedimiento aprobado del Programador de tareas. Pruebe nuevamente con esa identidad. Cambiar únicamente `TaskRunAs` en el JSON no actualiza las credenciales registradas.

### Renovar certificado o migrar de servidor

1. Planifique la renovación antes de la fecha de vencimiento.
2. Con una cuenta autorizada, ejecute Setup con `-ConfigureAzureResources` en el servidor de respaldo y seleccione la aplicación existente; alternativamente solicite al administrador preparar el certificado y actualice sus datos en el JSON.
3. Cree o seleccione el certificado nuevo y autorice su asociación a la aplicación.
4. Actualice el JSON y el acceso de la cuenta de la tarea a la nueva clave privada.
5. Valide un respaldo real con esa cuenta.
6. Retire las credenciales antiguas mediante el procedimiento de su organización, solo después de comprobar que ninguna otra carga las utiliza.

Los certificados creados por Setup no son exportables. Para otro servidor, cree un certificado local nuevo y agréguelo a la misma aplicación. Copiar solamente el script y el JSON no copia la clave privada.

### Supervisión

- Revise resultados programados, omitidos, fallos y antigüedad de `BackupTimestamp`.
- Supervise vencimiento de certificados, capacidad operativa y versiones acumuladas.
- Establezca rotación o archivado del log: el script agrega líneas y no lo rota automáticamente.
- Configure auditoría y alertas de Key Vault por separado; Setup solo lo recuerda.
- Proteja el script y el JSON contra escritura de usuarios no autorizados.

## 12. Solución de problemas

| Síntoma | Comprobación o acción |
|---|---|
| Falta `ActiveDirectory` | Instalar RSAT adecuado al sistema antes de Setup |
| Módulos disponibles para el administrador, no para la tarea | Revisar instalación AllUsers en Windows PowerShell y acceso de la cuenta |
| Configuración no encontrada | Setup local no genera un JSON inicial: preparar una copia de la plantilla con datos reales y revisar `-ConfigFile` y la acción de la tarea |
| Setup local requiere una propiedad del certificado | Completar `TenantId`, `AppId`, `CertThumbprint` y `CertStoreLocation` en el JSON; con identidad administrada usar `AuthMethod="ManagedIdentity"` |
| Se solicita `-ConfigureAzureResources` al crear certificado | Para usar el certificado ya preparado, omitir `-CreateSelfSignedCertificate`; no habilitar aprovisionamiento con una cuenta sin permisos |
| La plantilla muestra datos incorrectos | Sustituir todos los valores ficticios; no ejecutar Backup con el ejemplo sin adaptar |
| El tenant no coincide con la suscripción | Revisar Tenant ID y Subscription ID; seleccionar el tenant correcto |
| Key Vault existente sin RBAC | Seleccionar un vault compatible; no cambiar su modelo de permisos sin analizar otras aplicaciones |
| Aplicación no encontrada | Revisar client ID, tenant y permisos del instalador para consultar aplicaciones |
| Certificado no encontrado o sin clave privada | Revisar thumbprint y almacén en el servidor real; un `.cer` no sustituye un certificado con clave privada |
| `Cannot find path ...\Crypto\Keys\...` al conceder permisos | Actualizar el script y repetir Setup con el mismo JSON. Se comprueban las ubicaciones de equipo CNG/CSP; si falta la clave, revisar su instalación y proveedor. Si pertenece a un usuario, importar el PFX en `LocalMachine\My` con clave de equipo. No crear un archivo vacío ni omitir el permiso |
| Certificado vencido o aún no válido | Revisar vigencia, reloj del servidor y procedimiento de renovación |
| El certificado existe, pero falla la autenticación | Revisar asociación a la aplicación, tenant, client ID y lectura de la clave privada por la cuenta de ejecución |
| Error 403 al escribir secretos | Revisar RBAC y alcance, propagación de permisos, firewall, conectividad privada y sesión utilizada |
| Setup solicita sesión Azure o permisos de recursos | Omitir `-ConfigureAzureResources` y proporcionar un JSON completo de recursos existentes |
| Advertencia de lectura LAPS en aprovisionamiento | La muestra usa al instalador, no la cuenta AD de la tarea; Setup local omite esa consulta |
| Cero contraseñas respaldadas | Revisar OU, equipos habilitados, variante LAPS, disponibilidad de los atributos y permisos confidenciales |
| Muchos equipos omitidos | Revisar cuáles carecen de valor visible; un atributo vacío no demuestra permiso de lectura |
| Error de atributo AD inexistente | Comprobar el esquema y que `LapsAttribute` corresponda a la implementación |
| gMSA no utilizable | Solicitar al administrador AD revisar autorización del host, instalación local y `Test-ADServiceAccount` |
| La tarea no inicia | Revisar contraseña, derecho de trabajo por lotes, GPO de denegación, historial del Programador y permisos locales |
| `A specified logon session does not exist` (`0x80070520` / `1312`) con cuenta AD normal | Revisar `DisableDomainCreds` en `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` y la GPO efectiva **Network access: Do not allow storage of passwords and credentials for network authentication**. Con valor `1`, Setup se detiene antes de solicitar contraseña: pedir revisión al administrador o usar una gMSA autorizada. El script no cambia políticas. Si no está habilitada, revisar credenciales, estado de la cuenta, conectividad AD y derecho de trabajo por lotes; consultar `Microsoft-Windows-TaskScheduler/Operational`. El log distingue registro, verificación y prueba. No sustituir Password por S4U: el respaldo requiere acceso de red |
| Funciona manualmente, falla programado | Comparar identidades, módulos, permisos de archivo y clave privada; no usar S4U |
| Carpeta de tarea inválida o ausente | Usar `\` o crear previamente la carpeta en el Programador; no confundirla con una carpeta de disco |
| Se agotaron los diez minutos de prueba de Setup | Revisar si la tarea sigue activa; no interpretar el mensaje como cancelación de la tarea |
| Errores de escritura del log | Revisar permiso de modificación sobre `laps-backup.log` y acceso a las carpetas |
| El secreto histórico no está disponible como esperaba | Revisar versión, permisos y expiración configurada; no confundir expiración con eliminación |

Conserve el mensaje exacto, la hora, la identidad de ejecución y el resultado de la tarea al solicitar soporte. No adjunte contraseñas LAPS, secretos de aplicación ni claves privadas a tickets o conversaciones.

## 13. Lista final de puesta en producción

- [ ] Variante LAPS y OU verificadas.
- [ ] Cuenta AD real con permisos de lectura LAPS y trabajo por lotes.
- [ ] gMSA validada en el host, si aplica.
- [ ] Módulos disponibles para la cuenta de servicio.
- [ ] Key Vault con RBAC y conectividad desde el servidor.
- [ ] Certificado vigente, asociado a la aplicación y con clave privada accesible; o identidad administrada autorizada, si aplica.
- [ ] JSON con datos reales y ruta correcta en la tarea.
- [ ] Tarea registrada con nombre, carpeta, horario e identidad correctos.
- [ ] Prueba real completada; omitidos y errores revisados.
- [ ] Secretos y metadatos esperados comprobados sin divulgar contraseñas.
- [ ] Renovación de certificado, supervisión y mantenimiento del log definidos.
- [ ] Primera ejecución automática posterior confirmada.
