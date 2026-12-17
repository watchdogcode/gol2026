# Guia del notebook 09: investigacion de intrusion agentica



Esta guia contiene la documentacion trasladada del [notebook 09](09_investigacion_intrusion_agentica.ipynb). Para empezar, consultar el [README](README.md).



# Investigación de una posible intrusión agéntica

## Objetivo y límites

Investigar señales compatibles con explotación de servidores web, abuso de identidades de aplicaciones, persistencia y acceso a recursos de Azure. Las consultas identifican comportamientos que requieren validación: **no atribuyen la actividad a ARTEX ni demuestran el uso de IA**.

Este notebook es de **solo lectura**. No aísla equipos, modifica permisos, revoca sesiones ni recupera valores de secretos. Se entrega sin resultados y en modo de vista previa: ejecutar todas las celdas no inicia conexiones mientras las opciones de conexión y ejecución permanezcan desactivadas.

## Fuentes diferenciadas

| Origen de ejecución | Señales | Requisitos |
|---|---|---|
| **Defender XDR / Advanced Hunting** | Alertas y entidades, procesos, archivos, red, inventario de vulnerabilidades y autenticaciones de identidades de carga. | Servicios, licencias, retención y tablas disponibles; permiso de lectura para hunting. |
| **Microsoft Sentinel / AuditLogs** | Cambios en aplicaciones, principales de servicio, propietarios, credenciales, consentimientos y roles. | Registros de auditoría de Entra ID conectados al área de trabajo. |
| **Microsoft Sentinel / SecurityAlert** | Alertas de **Microsoft Defender for Cloud**, sus recursos y entidades. | Conector o integración de alertas de Defender for Cloud validado. No confundir este producto con Defender for Cloud Apps. |
| **Microsoft Sentinel / fuentes complementarias** | AzureActivity, AADServicePrincipalSignInLogs y AZKVAuditLogs. | Conectores y configuración de diagnóstico correspondientes. |

**No se presupone que las tablas de XDR estén ingeridas en Sentinel.** Las consultas XDR se ejecutan contra su propio proveedor. Si una tabla no está disponible, registrar la brecha; no sustituirla silenciosamente ni interpretar su ausencia como ausencia de compromiso.

## Secuencia de uso

1. Definir el intervalo UTC y, cuando se conozcan, las entidades investigadas.
2. Revisar las consultas en vista previa y configurar las conexiones autorizadas.
3. Comprobar cobertura y antigüedad de cada fuente por separado.
4. Investigar XDR, AuditLogs y Defender for Cloud; correlacionar únicamente identificadores verificados.
5. Revisar actividad posterior a la contención y documentar las limitaciones.

Aplicar el [playbook de intrusión agéntica](../../IR/Playbooks/Playbook%20IR%20-%20Intrusion%20Agentica.md), el [Plan CSIRT](../../IR/Plan%20de%20Respuesta%20a%20Incidentes%20CSIRT.md) y la [guía de Acceso Condicional](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md).

## 1. Preparación y configuración

La vista previa utiliza exclusivamente la biblioteca estándar de Python. La ejecución opcional utiliza `msticpy` y `pandas`, incluidos en las dependencias de esta carpeta. Usar una versión de MSTICPy que admita `M365DGraph`; el notebook rechaza la sustitución automática por el proveedor MDE, que no ofrece necesariamente todas las tablas XDR.

Configurar `MicrosoftDefender` y el área de trabajo de Sentinel en un archivo `msticpyconfig.yaml` **fuera del repositorio**, siguiendo las referencias al final. Configurar también `TokenCachePath` de Defender en una ubicación protegida fuera del repositorio, ya que el proveedor puede guardar una caché de tokens en el directorio de trabajo. Para XDR se utiliza autenticación delegada interactiva con Microsoft Graph y `ThreatHunting.Read.All`, sujeta a consentimiento, roles y Acceso Condicional. No desactivar controles ni habilitar Device Code para ejecutar este notebook.

Los identificadores de objeto del registro de aplicación y del principal de servicio son diferentes del identificador de cliente (`appId`). No intercambiarlos. Los filtros vacíos permiten una búsqueda inicial en todo el ámbito autorizado; empezar con una ventana pequeña para limitar coste y volumen.

## 2. Defender XDR: alertas y entidades

Obtener contexto de alertas de severidad alta/media y candidatos relacionados con explotación, webshells, credenciales o aplicaciones. Los términos son un filtro de investigación, no una firma de ARTEX. La ausencia de coincidencias no descarta otras técnicas. Las alertas correlacionadas no equivalen a incidentes distintos.

## 3. Defender XDR: ejecución, archivos y conexiones de IIS

Investigar procesos secundarios de `w3wp.exe`, archivos de script creados en `inetpub` y conexiones de procesos asociados. **Un archivo ASPX no demuestra la presencia de un webshell**: contrastar despliegues autorizados, árbol de procesos, hash, identidad y destino de red. Las conexiones pueden corresponder a servicios legítimos.

Estas búsquedas no dependen del inventario de vulnerabilidades: un equipo actualizado o ausente del inventario puede conservar persistencia. Para otros servidores web, ampliar los procesos y las rutas de forma explícita.

## 4. Defender XDR: contexto de exposición

Cruzar el inventario de vulnerabilidades con la observación más reciente del dispositivo. Las CVE corresponden al escenario ASP.NET/IIS del playbook; ampliar la lista según la inteligencia validada. **La exposición no confirma explotación.** `PublicIP` puede ser una salida NAT o proxy y no demuestra exposición entrante; utilizar `IsInternetFacing` y verificar el servicio publicado.

El inventario TVM representa el estado disponible, no una cronología histórica ni una verificación del parche. Una fila sin observación reciente de `DeviceInfo` indica información de dispositivo insuficiente, no un equipo seguro.

## 5. Defender XDR: identidades de aplicaciones e identidades administradas

Comparar los orígenes de autenticaciones satisfactorias con una línea base anterior y no solapada. Una IP nueva puede ser legítima; revisar cambios de infraestructura, NAT y automatizaciones. `Sin línea base` debe investigarse como falta de historia o alta reciente, no como una desviación confirmada.

La tabla `EntraIdSpnSignInEvents` depende de disponibilidad y licencia. Contiene principales de servicio e identidades administradas. Una autenticación satisfactoria **no prueba una operación posterior sobre el recurso**.

## 6. Sentinel / AuditLogs: persistencia y cambios de privilegios

Buscar cambios en aplicaciones, credenciales, propietarios, consentimientos, roles y políticas. La selección por categorías y nombres de operación es deliberadamente amplia: contrastar con cambios aprobados y verificar los nombres que emite el inquilino.

`TargetId` es un identificador de objeto de directorio, **no necesariamente un appId**. No se muestran valores de propiedades modificadas, ya que pueden contener datos sensibles. Revisar detalles originales únicamente en una ubicación autorizada.

## 7. Sentinel / Microsoft Defender for Cloud: alertas y entidades

Primero descubrir los valores reales de `ProductName` y `ProviderName`. La documentación del conector identifica `Azure Security Center` como nombre de producto; `ProviderName` puede no estar informado. **No filtrar exclusivamente por `ProviderName == "ASC"`.** Se incluyen nombres habituales de producto para revisar su correspondencia con el entorno.

Estas consultas cubren alertas de Defender for Cloud, no todo su inventario CSPM ni todas sus recomendaciones. `SecurityAlert` puede contener otros productos: que exista la tabla no demuestra que Defender for Cloud esté conectado. Cero alertas del producto requiere comprobar el conector, las suscripciones cubiertas, los planes y la retención.

La consulta de entidades extrae candidatos de bolsas dinámicas. El esquema puede variar; no equiparar un nombre de host, una IP o un identificador de recurso con un objeto de Entra ID.

## 8. Sentinel: plano de control y acceso a secretos

**AzureActivity** permite revisar cambios de RBAC, acceso a Key Vault, configuración de diagnóstico y protección de seguridad. No registra por sí solo las lecturas de secretos.

**AZKVAuditLogs** aporta operaciones del plano de datos de Key Vault cuando está habilitado el diagnóstico en modo específico de recurso. Se conservan éxitos y fallos para investigación. Si el entorno usa `AzureDiagnostics`, adaptar y validar explícitamente el esquema; no tratar la ausencia de `AZKVAuditLogs` como ausencia de accesos. La extracción de identificadores desde `Identity.claim` debe verificarse en el entorno.

## 9. Actividad posterior a la contención

Definir `CONTAINMENT_UTC` y el `TARGET_SP_OBJECT_ID` confirmado. La primera consulta revisa nuevas autenticaciones satisfactorias en Entra ID; la segunda busca lecturas satisfactorias en Key Vault. **No son equivalentes:** un token emitido antes del bloqueo puede permitir acceso sin un nuevo inicio de sesión.

Los resultados son candidatos a validar, no actividad maliciosa confirmada. La ausencia de filas no acredita contención si faltan registros, la identidad no se extrae correctamente o el recurso investigado no es Key Vault. Extender la revisión a Storage, Microsoft 365 y otros destinos implicados. No reactivar aplicaciones por el mero transcurso de 90 minutos.

## 10. Conexión y ejecución opcional

Revisar el catálogo anterior antes de habilitar conexiones. Configurar únicamente los orígenes autorizados y volver a ejecutar desde la configuración si se cambian fechas o filtros. Para ejecutar consultas, establecer `EXECUTE_QUERIES = True` y seleccionar identificadores concretos en `SELECTED_QUERIES`.

La comprobación de cobertura consulta cada tabla por separado. Una tabla accesible sin registros se informa como **sin registros; cobertura no demostrada**, no como una fuente sana. Los errores se registran con origen y consulta; no se convierten en conjuntos vacíos. Los errores inesperados detienen la celda para evitar resultados aparentemente completos.

No se exportan resultados automáticamente. Antes de guardar el notebook, borrar las salidas que contengan información del entorno. Las consultas tienen un límite de presentación; alcanzar el límite exige acotar o paginar la investigación, no asumir que se han visto todos los eventos.

## 11. Correlación y registro del incidente

| Relación que se investiga | Claves y evidencia necesarias |
|---|---|
| Proceso IIS → conexión | `DeviceId`, PID y hora de creación del proceso; comparar con `InitiatingProcessId` y `InitiatingProcessCreationTime`. Un PID aislado puede reutilizarse. |
| XDR → recurso de Azure | Resolver el `DeviceId` mediante `DeviceInfo.AzureResourceId` cuando esté disponible y contrastarlo con el identificador de recurso de Defender for Cloud. No unir por nombre de host abreviado. |
| Auditoría → identidad de carga | Contrastar `AuditLogs.TargetResources[].id` o `ActorObjectId` con el `ServicePrincipalId` confirmado. Resolver por separado el objeto de aplicación y el appId. |
| Identidad → acceso a Key Vault | Comparar el identificador de objeto del principal con las notificaciones de identidad del registro; confirmar recurso, operación, resultado y hora. |
| Alertas entre productos | Revisar identificadores originales y entidades antes de sumar alertas: una misma detección puede aparecer en XDR y Sentinel. |

La proximidad temporal o una IP compartida solo aportan contexto, no confirman una cadena de ataque. Las operaciones administrativas legítimas y los despliegues pueden producir señales similares.

### Resumen para el CSIRT

- Incidente y responsable: completar en el sistema de gestión autorizado.
- Intervalo UTC, filtros, consulta y hash KQL: documentar el alcance exacto.
- Activos e identidades: clasificar como compromiso confirmado, sospechoso, sin indicios con cobertura o sin visibilidad suficiente.
- Evidencia: distinguir exposición, comportamiento observado y acceso efectivo. Registrar fuentes ausentes, errores, retrasos de ingesta y límites de resultados.
- Decisión: investigar, supervisar, escalar o proponer contención al IC conforme al Plan CSIRT.
- Recuperación: no declarar contención completa sin verificar el acceso residual a los recursos implicados.
- Custodia: preservar los originales en almacenamiento autorizado; no guardar secretos, tokens ni resultados sensibles en Git.

## Referencias técnicas

- [Esquema de Advanced Hunting de Defender XDR](https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-tables).
- [Autenticaciones de principales de servicio en XDR](https://learn.microsoft.com/defender-xdr/advanced-hunting-entraidspnsigninevents-table).
- [Esquema AuditLogs](https://learn.microsoft.com/azure/azure-monitor/reference/tables/auditlogs).
- [Esquema de alertas de Defender for Cloud en Sentinel](https://learn.microsoft.com/azure/defender-for-cloud/alerts-schemas).
- [Esquema SecurityAlert](https://learn.microsoft.com/azure/azure-monitor/reference/tables/securityalert).
- [Esquema AZKVAuditLogs](https://learn.microsoft.com/azure/azure-monitor/reference/tables/azkvauditlogs).
- [Proveedor Defender de MSTICPy](https://msticpy.readthedocs.io/en/latest/data_acquisition/DataProv-MSDefender.html).
- [Proveedor Sentinel de MSTICPy](https://msticpy.readthedocs.io/en/latest/data_acquisition/DataProv-MSSentinel.html).

