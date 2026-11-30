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

Es un asistente interactivo que debe ejecutarse como administrador en el servidor que realizará los respaldos. Solicita los datos del entorno y confirma la creación o reutilización de recursos. Guarda la configuración y ofrece configurar la tarea programada.

**Guardar el JSON o crear la tarea no demuestra que el respaldo funcione.** La comprobación final debe realizarse con la cuenta real de la tarea.

### Modo Backup: operación

Es no interactivo: carga el JSON, autentica en Azure, consulta AD, escribe los secretos y registra el resultado. No instala módulos ni solicita credenciales.

### Identidades utilizadas

| Identidad | Función |
|---|---|
| Usuario que ejecuta Setup | Configuración local e instalación; administración de los recursos Azure y de la aplicación seleccionada |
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
- Módulo `Az.Resources` adicional para Setup.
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

### Azure y Microsoft Entra ID

- Tenant y suscripción existentes.
- Permisos del instalador para consultar o administrar los recursos seleccionados, las credenciales de la aplicación y las asignaciones RBAC.
- Key Vault con autorización **Azure RBAC**. El script no convierte un vault existente basado en políticas de acceso.
- Service Principal autorizado mediante el rol **Key Vault Secrets Officer** en el vault, creado o reutilizado durante Setup.
- Certificado local vigente con clave privada, asociado al App Registration; también puede crearse durante Setup.

La creación de un vault nuevo configura retención de eliminación temporal de 90 días y protección contra purga. Revise las implicaciones de esta protección antes de autorizar su creación.

## 4. Archivos y datos que debe preparar

| Archivo | Uso |
|---|---|
| [LAPS.ps1](./LAPS.ps1) | Script de instalación y respaldo |
| [laps-backup-config.example.json](./laps-backup-config.example.json) | Plantilla con datos ficticios; no es una configuración operativa |
| `laps-backup-config.json` | Nombre predeterminado del JSON que genera Setup, junto al script |
| `laps-backup.log` | Log acumulado, siempre junto al script |

Proteja la carpeta frente a modificaciones no autorizadas. El JSON no contiene contraseñas, pero sí controla el destino y el ámbito del respaldo.

Antes de comenzar, tenga disponibles:

| Dato | Ejemplo ficticio |
|---|---|
| Tenant ID | GUID del tenant de Entra |
| Subscription ID | GUID de la suscripción del vault |
| Resource Group | `rg-laps-produccion` |
| Región para recursos nuevos | `eastus` |
| Key Vault | `kv-laps-ejemplo` |
| Application (client) ID existente | GUID del App Registration |
| OU base | `OU=Equipos,DC=contoso,DC=com` |
| Variante | `ms-Mcs-AdmPwd` para Legacy |
| Prefijo de secretos | `LAPS-` |
| Thumbprint, si reutiliza certificado | Huella del certificado local con clave privada |
| Cuenta AD | `CONTOSO\svc-laps` o `CONTOSO\gmsa-laps$` |
| Tarea: nombre, carpeta y hora | `LAPS-Backup`, `\`, `03:00` |

No confunda el **Application (client) ID**, el **Object ID de la aplicación** y el **Object ID del Service Principal**. Setup solicita el client ID para localizar una aplicación existente y obtiene los otros identificadores.

## 5. Instalación con recursos existentes

Este procedimiento corresponde al escenario donde el Key Vault, el App Registration y la cuenta de servicio AD ya están preparados.

### 5.1 Iniciar el asistente

Abra **Windows PowerShell como administrador** en el servidor de respaldo:

```powershell
powershell.exe -NoProfile -File "C:\temp\LAPS.ps1" -Mode Setup -ConfigFile "C:\temp\laps-backup-config.json"
```

Las rutas de este manual corresponden a la ubicación actual. Si instala en otra carpeta, ajuste todas las rutas. No utilice `-NonInteractive` para Setup.

También puede editar una copia del JSON de ejemplo y proporcionarla mediante `-ConfigFile`. Reemplace sus valores ficticios antes de usarla. No sobrescriba una configuración operativa con la plantilla.

### 5.2 Responder las preguntas

| Paso | Qué indicar o confirmar |
|---|---|
| Dependencias | Autorizar la instalación de módulos Az faltantes, si corresponde |
| JSON existente | Confirmar su uso como valores iniciales cuando se solicite |
| Tenant | Introducir el Tenant ID; completar el inicio de sesión por código de dispositivo |
| Suscripción | Elegir el Subscription ID mostrado que corresponde al vault |
| Datos del entorno | Introducir Resource Group, región, vault, OU, variante LAPS y prefijo |
| Resource Group existente | Responder `s` para reutilizarlo |
| Key Vault existente | Responder `s` para reutilizarlo; debe utilizar RBAC |
| App Registration | Responder `s` a reutilizar e introducir el Application (client) ID |
| Confirmación de aplicación | Verificar nombre, client ID y tenant antes de aceptar |
| Service Principal | Reutilizar el encontrado o autorizar crearlo si falta en el tenant |
| Certificado | Elegir `e` para uno existente o `c` para crear uno autofirmado |
| Credencial en la aplicación | Reutilizar la existente o autorizar agregar el certificado sin eliminar otras credenciales |
| Rol del vault | Reutilizar la asignación existente o autorizar crear Key Vault Secrets Officer |
| Guardar JSON | Confirmar creación o actualización del archivo |
| Comprobación AD | Revisar el resultado de la muestra realizada con el instalador |
| Configurar tarea | Responder `s` y proporcionar nombre, carpeta existente, hora y cuenta de servicio |
| Ejecutar prueba | Responder `s` cuando quiera realizar un respaldo real con la cuenta de la tarea |
| Crear o actualizar tarea | Confirmar la operación sobre la tarea seleccionada |
| Cuenta normal | Introducir su contraseña en el campo seguro cuando se solicite |
| Permisos locales | Autorizar la lectura del script, JSON y clave privada, y la escritura del log; o prepararlos manualmente |

Los valores entre corchetes son los predeterminados que se aceptan al presionar Enter. Las preguntas de creación de varios recursos tienen `n` como valor inicial: lea cada confirmación antes de continuar. Las respuestas inválidas se vuelven a solicitar.

**Si un recurso que esperaba reutilizar aparece como inexistente, no autorice su creación sin comprobar nombre, tenant, suscripción y Resource Group.**

Si aparece una aplicación con el mismo nombre al intentar crear una nueva, el asistente muestra las coincidencias y solicita el client ID que debe reutilizarse.

### 5.3 Consideraciones del certificado

- Para la tarea de servicio, utilice `Cert:\LocalMachine\My`.
- Un certificado existente debe estar vigente, tener clave privada y estar disponible en ese servidor.
- Un archivo `.cer` por sí solo no contiene la clave privada necesaria para autenticarse.
- Setup crea certificados autofirmados no exportables con vigencia de dos años.
- Autorizar la ACL de la clave permite usarla a la cuenta indicada; no delega permisos de AD.

Para seleccionar directamente la creación de un certificado nuevo:

```powershell
powershell.exe -NoProfile -File "C:\temp\LAPS.ps1" -Mode Setup -ConfigFile "C:\temp\laps-backup-config.json" -CreateSelfSignedCertificate -CertificateSubject "CN=LAPS-Backup-Produccion"
```

Este comando sigue siendo interactivo. **No lo use en cada reconfiguración si desea conservar el certificado existente**, porque selecciona la creación de uno nuevo.

### 5.4 Qué ocurre al cancelar

Puede cancelar con `Ctrl+C` o rechazar una operación. Los cambios se aplican paso a paso: **no hay reversión automática** de recursos creados, certificados registrados o permisos asignados.

Si falla la creación o validación de la tarea, el JSON puede haber quedado guardado. Revise el log y el estado real de los recursos antes de repetir Setup.

## 6. Parámetros de ejecución

| Parámetro | Uso |
|---|---|
| `-Mode Setup` | Instalación o reconfiguración interactiva como administrador |
| `-Mode Backup` | Respaldo no interactivo |
| `-ConfigFile` | Ruta del JSON que Setup escribe y Backup lee |
| `-CreateSelfSignedCertificate` | En Setup, selecciona crear un certificado nuevo |
| `-CertificateSubject` | En Setup, valor inicial del Subject para un certificado nuevo |
| `-CertificateStoreLocation` | En Setup, almacén del certificado; se guarda en el JSON |

Sin `-ConfigFile`, se utiliza `laps-backup-config.json` junto al script, no en la carpeta actual de la consola. Backup utiliza los datos del certificado guardados en el JSON.

Para consultar la ayuda integrada:

```powershell
Get-Help "C:\temp\LAPS.ps1" -Full
```

## 7. Configuración JSON

Use [laps-backup-config.example.json](./laps-backup-config.example.json) como referencia de estructura. En JSON, las barras invertidas se duplican: `"CONTOSO\\svc-laps"` representa `CONTOSO\svc-laps` y `"\\"` representa `\`.

| Propiedad | Significado |
|---|---|
| `SubscriptionId`, `TenantId` | Contexto de Azure y Entra |
| `ResourceGroup`, `Location` | Referencias de los recursos, utilizadas también por Setup |
| `KeyVaultName` | Nombre del vault utilizado por Backup |
| `KeyVaultUri` | URI registrada como referencia; Backup dirige las escrituras mediante `KeyVaultName` |
| `AppId` | Application (client) ID utilizado para autenticar |
| `AppObjectId`, `ServicePrincipalObjectId` | Identificadores obtenidos durante Setup |
| `AuthMethod` | Método de autenticación de Azure |
| `CertThumbprint`, `CertStoreLocation` | Certificado local utilizado por Backup |
| `ADSearchBase` | DN de la OU o base de búsqueda |
| `LapsAttribute` | Variante de contraseña LAPS seleccionada |
| `SecretNamePrefix` | Prefijo del secreto, por defecto `LAPS-` |
| `TaskRunAs`, `TaskRunTime`, `TaskName`, `TaskPath` | Valores ofrecidos para configurar la tarea en Setup |
| `CreatedAt` | Marca de tiempo escrita al generar la configuración en Setup |

**Editar las propiedades `Task*` no modifica una tarea ya registrada.** Repita Setup y confirme su actualización. Tampoco basta con cambiar `KeyVaultUri` para cambiar el destino del respaldo.

Setup configura `AuthMethod` como `ServicePrincipalCertificate`. Backup admite además:

- `ManagedIdentity`: identidad administrada de sistema de una VM Azure, habilitada y autorizada previamente en el vault. Requiere ajuste manual del JSON y conectividad hacia AD. Si repite Setup, revise el método, pues vuelve a configurar certificado.
- `ServicePrincipal`: compatibilidad heredada con el secreto `LapsBackupSPSecret` mediante SecretManagement cuando no hay un thumbprint configurado. No es el flujo preparado por Setup ni el recomendado para una instalación nueva.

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

Repita el comando de Setup con el mismo JSON, seleccione recursos existentes y el certificado actual. Confirme la actualización de la tarea.

Si mueve el script, ajuste también los permisos y la acción de la tarea. El log se escribirá junto a la nueva ubicación del script.

### Cambiar la contraseña de una cuenta AD normal

Actualice las credenciales de la tarea mediante Setup o el procedimiento aprobado del Programador de tareas. Pruebe nuevamente con esa identidad. Cambiar únicamente `TaskRunAs` en el JSON no actualiza las credenciales registradas.

### Renovar certificado o migrar de servidor

1. Planifique la renovación antes de la fecha de vencimiento.
2. Ejecute Setup en el servidor de respaldo y seleccione la aplicación existente.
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
| Configuración no encontrada | Usar la ruta correcta en `-ConfigFile`; comprobar la acción de la tarea |
| La plantilla muestra datos incorrectos | Sustituir todos los valores ficticios; no ejecutar Backup con el ejemplo sin adaptar |
| El tenant no coincide con la suscripción | Revisar Tenant ID y Subscription ID; seleccionar el tenant correcto |
| Key Vault existente sin RBAC | Seleccionar un vault compatible; no cambiar su modelo de permisos sin analizar otras aplicaciones |
| Aplicación no encontrada | Revisar client ID, tenant y permisos del instalador para consultar aplicaciones |
| Certificado no encontrado o sin clave privada | Revisar thumbprint y almacén en el servidor real; un `.cer` no sustituye un certificado con clave privada |
| Certificado vencido o aún no válido | Revisar vigencia, reloj del servidor y procedimiento de renovación |
| El certificado existe, pero falla la autenticación | Revisar asociación a la aplicación, tenant, client ID y lectura de la clave privada por la cuenta de ejecución |
| Error 403 al escribir secretos | Revisar RBAC y alcance, propagación de permisos, firewall, conectividad privada y sesión utilizada |
| Advertencia de lectura LAPS en Setup | La muestra usa al instalador, no la cuenta AD de la tarea; comprobar con la identidad real |
| Cero contraseñas respaldadas | Revisar OU, equipos habilitados, variante LAPS, disponibilidad de los atributos y permisos confidenciales |
| Muchos equipos omitidos | Revisar cuáles carecen de valor visible; un atributo vacío no demuestra permiso de lectura |
| Error de atributo AD inexistente | Comprobar el esquema y que `LapsAttribute` corresponda a la implementación |
| gMSA no utilizable | Solicitar al administrador AD revisar autorización del host, instalación local y `Test-ADServiceAccount` |
| La tarea no inicia | Revisar contraseña, derecho de trabajo por lotes, GPO de denegación, historial del Programador y permisos locales |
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
- [ ] Certificado vigente, asociado a la aplicación y con clave privada accesible.
- [ ] JSON con datos reales y ruta correcta en la tarea.
- [ ] Tarea registrada con nombre, carpeta, horario e identidad correctos.
- [ ] Prueba real completada; omitidos y errores revisados.
- [ ] Secretos y metadatos esperados comprobados sin divulgar contraseñas.
- [ ] Renovación de certificado, supervisión y mantenimiento del log definidos.
- [ ] Primera ejecución automática posterior confirmada.
