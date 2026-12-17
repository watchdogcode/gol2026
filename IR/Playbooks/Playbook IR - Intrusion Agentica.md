# Playbook IR - Intrusión agéntica

**Proyecto GOL 2026 — Marco SecOps Microsoft Defender XDR**

**Tecnologías de referencia:** Microsoft Defender XDR, Defender for Endpoint (MDE), Microsoft Entra ID, Defender for Cloud Apps (MDA) y Defender for Identity (MDI). Incorporar Defender for Office 365 (MDO) cuando existan indicios relacionados con correo electrónico y Microsoft Sentinel cuando se disponga de telemetría integrada.

**Estado:** pendiente de validación en simulacro.

**Responsables y comunicación:** aplicar el [flujo de escalamiento del Plan CSIRT, §7](../Plan%20de%20Respuesta%20a%20Incidentes%20CSIRT.md#7-flujo-de-escalamiento-y-matriz-de-comunicación). Completar y validar los contactos de guardia del [Anexo B](../Plan%20de%20Respuesta%20a%20Incidentes%20CSIRT.md#anexo-b--lista-de-contactos-a-completar-por-el-equipo) y acordar un canal fuera de banda; el plan contiene campos pendientes de completar.

---

## 1. Escenario y alcance

**Objetivo.** Establecer las acciones de detección, análisis, contención, erradicación y recuperación ante una posible intrusión agéntica, coordinadas dentro del proceso de respuesta a incidentes de GOL.

**Escenario de referencia.** Un servidor ASP.NET/IIS expuesto genera una alerta de posible compromiso. Posteriormente, una aplicación de Entra ID registra actividad anómala y se detectan cambios de permisos o accesos a secretos de Azure. Estas señales pueden corresponder a una misma intrusión o a eventos independientes; deben correlacionarse sin esperar a confirmar la secuencia completa.

**Criterio de actuación.** Microsoft observó campañas habilitadas por inteligencia artificial (IA) que alcanzaron acceso privilegiado en menos de tres horas. **La respuesta no debe condicionarse a la atribución de la actividad a ARTEX ni a la confirmación del uso de IA.** [1][2]

**Condiciones de preparación.** Verificar los contactos de guardia, las autorizaciones de contención, el acceso administrativo de emergencia y la cobertura de telemetría. La existencia de guías, consultas o diseños de automatización en el repositorio no acredita su despliegue ni su validación en el entorno.

## 2. Indicadores y criterios de activación

- Actividad anómala en IIS o en el firewall de aplicaciones web (WAF), correlacionada con procesos, accesos a credenciales o conexiones salientes inesperadas en MDE.
- Incorporación no autorizada de credenciales, propietarios, permisos de API, consentimientos o roles; o actividad atípica de principales de servicio (*service principals*) e identidades administradas.
- Lecturas anómalas de secretos o datos, indicios de movimiento lateral hacia el entorno híbrido o cambios que reduzcan la visibilidad de seguridad.

## 3. Severidad sugerida

**El [Plan CSIRT, §§4–7](../Plan%20de%20Respuesta%20a%20Incidentes%20CSIRT.md) es la referencia normativa para las severidades, el escalamiento y los acuerdos de nivel de servicio (SLA).** El analista SOC T1 propone la severidad; el comandante del incidente (*Incident Commander*, IC) la confirma y documenta la justificación de cualquier modificación.

| Severidad GOL | Aplicación al escenario | MTTA / MTTC / MTTR (Plan §5) |
|---|---|---|
| **Crítico** | Compromiso confirmado o indicios sólidos de control de una identidad privilegiada, del inquilino de Entra ID, de componentes de nivel 0 (Tier 0) o del almacén de secretos; exfiltración o propagación activa con impacto crítico. Escalar de inmediato de SOC T1 al IC. | ≤ 15 min / ≤ 1 h / ≤ 8 h |
| **Alto** | Compromiso confirmado de un host o una identidad sin indicios de acceso privilegiado ni propagación crítica. Escalamiento: SOC T1 → SOC T2 → IC. | ≤ 30 min / ≤ 4 h / ≤ 24 h |

Aplicar las categorías **Medio** o **Bajo** conforme al Plan CSIRT, cuando corresponda. Derivar a gestión de vulnerabilidades las exposiciones sin indicios de compromiso y realizar una revisión retrospectiva. **La ausencia de registros no descarta una intrusión.** Escalar al IC cuando una brecha de visibilidad impida determinar el alcance o verificar la contención.

## 4. Detección y análisis

### 4.1. Registro y coordinación inicial

Crear el incidente o correlacionarlo con uno existente en la [cola de Defender XDR](https://security.microsoft.com/incidents), plataforma principal de gestión operativa de GOL. Vincular los identificadores de Sentinel y de otros casos relacionados, sin crear un incidente principal por cada ámbito de investigación. Registrar las marcas de tiempo en UTC conforme a los estados GOL: **Nuevo → Triage → Investigación/Análisis → Contención → Erradicación → Recuperación → Cierre → Post-Incident Review**.

Los estados anteriores conservan la nomenclatura del Plan CSIRT. El acceso a las páginas operativas de Defender requiere autenticación y permisos en el entorno correspondiente.

### 4.2. Secuencia de respuesta inicial

| Ventana orientativa desde T0 (primera alerta creíble) | Responsable | Acción y evidencia de salida |
|---|---|---|
| **0–15 min** | SOC T1 / IC | Acusar recibo de la alerta, proponer la severidad, correlacionar incidentes y entidades, escalar los casos críticos y habilitar un canal seguro de coordinación. Registrar el host, el usuario, el `appId`, el ID de objeto del principal de servicio, el recurso y la hora UTC. Ante un ataque activo, iniciar las acciones de contención incluidas en las autorizaciones vigentes, sin esperar al siguiente intervalo. |
| **15–60 min** | SOC T2 + Threat Hunter + equipos técnicos | Preservar la telemetría, contener la infraestructura y las identidades afectadas, validar el acceso de emergencia y delimitar el alcance, mediante acciones en paralelo. Confirmar la eficacia de la contención en el recurso de destino. |
| **60–180 min** | IC + SOC T2 + responsable del sistema o negocio (Owner) | Revisar la actividad residual, los privilegios y los accesos efectivos; confirmar las rotaciones y determinar si se requiere ampliar la contención. Entregar un inventario de activos e identidades con la siguiente clasificación: **compromiso confirmado / compromiso sospechoso / sin indicios con cobertura de telemetría / sin visibilidad suficiente**. |

Estas ventanas son orientativas: no sustituyen los SLA del Plan CSIRT ni modifican su medición por transiciones de estado. Si los tokens residuales continúan permitiendo el acceso y este no puede bloquearse en el recurso, registrar la contención como pendiente y escalar el riesgo de incumplimiento. **No declarar una contención efectiva únicamente para acreditar el cumplimiento del SLA.**

### 4.3. Recursos GOL para la investigación y verificación

| Ámbito | Recursos del repositorio | Aplicación al incidente |
|---|---|---|
| **XDR / IR** | [Paquete KQL IR](../Paquete%20KQL%20IR%20-%20Advanced%20Hunting.md): consultas 1.1–1.2, 2.4–2.5, 3.3–3.5 y 4.1–4.3 | Correlacionar alertas y entidades; ampliar la investigación por dispositivo o IP; revisar consentimientos e inicios de sesión de usuarios y comprobar el aislamiento y la recurrencia. La consulta 4.1 no acredita el cese del uso de tokens de aplicación. |
| **MDE / IIS** | [Paquete KQL MDE](../../MDE/Paquete%20KQL%20MDE%20-%20Advanced%20Hunting.md) y [guía del informe de vulnerabilidades](../../MDE/Scripts/Instrucciones%20-%20New-DefenderVulnerabilityReport.md) | Investigar persistencia en tareas y servicios, así como conexiones anómalas. Utilizar el informe para priorizar la exposición; verificar por separado las actualizaciones oficiales aplicables y su instalación. |
| **Entra ID / MDA** | [Paquete KQL Entra ID](../../EntraID/Paquete%20KQL%20EntraID%20-%20Advanced%20Hunting.md), secciones 2, 6.2 y 7.3; [Paquete KQL MDA](../../MDA/Paquete%20KQL%20MDA%20-%20Advanced%20Hunting.md), consultas OAuth | Revisar los inicios de sesión de identidades de carga de trabajo, la actividad de los principales de servicio, los nuevos consentimientos y los permisos de riesgo. Complementar con la auditoría de Entra ID y los registros del recurso: la emisión de un token y el acceso efectivo son eventos distintos. |
| **MDI / MDO** | [Paquete KQL MDI](../../MDI/Paquete%20KQL%20MDI%20-%20Advanced%20Hunting.md), secciones 1 y 7; [Paquete KQL MDO](../../MDO/Paquete%20KQL%20MDO%20-%20Advanced%20Hunting.md), cuando existan indicios relacionados con correo electrónico | Investigar alertas de Active Directory (AD) y movimiento lateral. Si el correo está implicado, aplicar el procedimiento de MDO y las consultas 2.7–2.8 y 3.2 del paquete IR para investigar destinatarios, clics, reenvíos y delegaciones. |
| **Sentinel / DHCP-DNS** | [Guía operativa](../../Sentinel/Guia%20Operativa/guia_operativa_microsoft_sentinel.md), [consulta de investigación por IP](../../Sentinel/Hunting/06_investigation_ip_timeline.kql) y [notebooks DHCP/DNS](../../Sentinel/Notebooks/README.md) | Cuando existan datos DHCP/DNS ingeridos y funciones de normalización publicadas, reconstruir las relaciones entre IP, MAC, host y dominio. Estas fuentes no sustituyen los registros de WAF/IIS, la auditoría de Azure ni los registros de las aplicaciones. |

Para cada consulta, registrar el entorno de ejecución (Advanced Hunting o área de trabajo de Sentinel), el intervalo en UTC, los filtros, las tablas disponibles, los resultados y la evidencia exportada. Validar el esquema, los conectores, los permisos y la retención antes de interpretar la ausencia de resultados.

Las consultas 4.1–4.3 del paquete IR aportan evidencia parcial sobre autenticación de usuarios, conexiones de red e indicadores conocidos. La ausencia de resultados no demuestra, por sí sola, la contención o la erradicación; corroborar el resultado con el estado de las acciones y la telemetría del recurso de destino.

### 4.4. Preservación de evidencia y búsqueda de amenazas

Ejecutar las siguientes actividades en paralelo a la contención:

- **Host y red:** recopilar registros de IIS, WAF, servidores proxy, firewall, DNS, EDR y eventos de Windows. Investigar tráfico web anómalo coincidente con procesos o conexiones inesperados, cambios de configuración y accesos a credenciales. Preservar los registros y, cuando sea seguro y pertinente, capturas de memoria o instantáneas antes de reiniciar o reconstruir. No retrasar un aislamiento urgente para realizar una captura extensa.
- **Identidad:** auditoría y registros de inicio de sesión de Entra ID para usuarios, principales de servicio e identidades administradas. Revisar cambios no autorizados en credenciales, propietarios, permisos de aplicación, consentimientos, asignaciones de roles, métodos MFA y Acceso Condicional. Consultar App Governance cuando esté disponible; la contención no debe retrasarse por la falta de licencias.
- **Planos de control y de datos:** consultar Azure Activity Log para identificar cambios administrativos. Utilizar los registros de diagnóstico de Key Vault y Storage, así como la auditoría de Microsoft 365 y de los recursos de destino, para investigar accesos efectivos. La ausencia de auditoría del plano de datos no demuestra que no se hayan producido lecturas o descargas.
- **Correlación:** iniciar con las 24 h previas a T0 y ampliar el análisis retrospectivo hasta un estado conocido y confiable, según la retención y los hallazgos. Correlacionar la hora UTC, la identidad, el ID de objeto, la IP, el recurso, la operación y el ID de correlación, cuando esté disponible. Documentar las brechas de telemetría. Preservar los originales en almacenamiento de acceso restringido e inmutable cuando sea posible, con hash cuando corresponda y cadena de custodia. No incorporar secretos al expediente del incidente.

## 5. Contención

Consultar el [índice de la guía GOL de Acceso Condicional para intrusión agéntica](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#índice), que reúne la descripción, la configuración y los criterios de validación de las 14 políticas basadas en las recomendaciones de DART. Antes de activar un control, seguir el [procedimiento de despliegue y verificación](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#despliegue-y-verificación). Seleccionar los controles según el ámbito afectado y verificar los controles equivalentes existentes, las licencias y las dependencias. Las [CAP A–C](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#políticas-de-emergencia) deben permanecer desactivadas fuera de una emergencia autorizada.

El **IC** autoriza las acciones de alto impacto. SOC T2 ejecuta la contención en coordinación con los equipos de Entra ID/Azure, infraestructura y aplicaciones, desde estaciones administrativas confiables. El **Owner** valida las dependencias, autoriza las ventanas de intervención y verifica la recuperación. Revisar el [Centro de acciones (Action Center)](https://security.microsoft.com/action-center) para evitar duplicar o revertir acciones ya aplicadas mediante investigación y respuesta automatizadas (AIR) o interrupción automática de ataques (Attack Disruption); verificar su alcance y eficacia. Si la integridad del inquilino está en duda, utilizar el canal fuera de banda y escalar mediante el Enlace CISO. Aplicar la matriz de comunicación y los criterios de escalamiento a Legal/RH del Plan CSIRT.

### 5.1. Ámbito A: infraestructura ASP.NET/IIS

**Responsables:** infraestructura, redes y SOC T2.

- Retirar el host sospechoso del balanceador de carga y aislarlo mediante EDR o controles de red, manteniendo un canal forense autorizado.
- Si el aislamiento total no es viable, restringir el tráfico de entrada y salida, documentar el riesgo y acordar con el IC el plazo de revisión de la medida.
- Considerar el WAF y las restricciones de red como controles temporales; no sustituyen la instalación de actualizaciones.

### 5.2. Ámbito B: identidades de aplicación en Entra ID

**Responsables:** gestión de identidades y accesos (IAM) y responsable de la aplicación.

Consultar [CAP W01: bloqueo desde redes maliciosas](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#cap-w01), [CAP W02: bloqueo por riesgo alto](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#cap-w02) y, para una emergencia autorizada, [CAP C: bloqueo amplio de identidades de carga](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#cap-c). Verificar primero el [alcance de las identidades de carga](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#alcance-de-las-identidades-de-carga).

1. Identificar la aplicación, los registros y los principales de servicio (*service principals*) afectados. Revisar sus propietarios, consumidores, credenciales, permisos de API concedidos, consentimientos y asignaciones efectivas de control de acceso basado en roles (RBAC). Si se confirma el compromiso o el riesgo alto de una aplicación, ejecutar estas acciones como parte del mismo cambio, **en este orden**: (a) impedir el inicio de sesión en **Enterprise applications**; (b) desactivar el registro en **App registrations** si está bajo control de la organización. Registrar la hora UTC en que se confirmó el último bloqueo. Si la aplicación es externa o multiinquilino, bloquear el principal de servicio local según corresponda, restringir el acceso en el recurso de destino y coordinar la respuesta con el proveedor. No dar por hecho que la organización controla el registro original. [1]
2. Durante la interrupción, retirar las credenciales comprometidas o no reconocidas, reemplazar los secretos de cliente de la aplicación afectada y revisar los certificados y las credenciales federadas. Retirar los propietarios, consentimientos y roles no autorizados; validar los permisos efectivos, no solo los declarados en el registro. Priorizar identidades administradas para cargas compatibles, federación o certificados frente a secretos de larga duración. Verificar previamente la integridad del almacén de secretos y los accesos efectivos a este.
3. **Los tokens de acceso ya emitidos pueden conservar su validez** aunque se desactive la aplicación o se roten los secretos. No asumir su invalidación inmediata mediante la evaluación continua de acceso (CAE). Restringir también el acceso en los recursos de destino cuando sea viable y verificar las operaciones que continúan ejecutándose correctamente. Aplicar, como control complementario, Acceso Condicional para identidades de carga donde exista cobertura. [1]
4. Mantener la aplicación deshabilitada **al menos 90 minutos** desde la confirmación del último bloqueo, conforme a la referencia operativa de DART. Ampliar el periodo si la vigencia efectiva de los tokens es mayor, no puede demostrarse el bloqueo de nuevas emisiones o persiste actividad no autorizada. El transcurso de 90 minutos **no autoriza, por sí solo, la reactivación**; cumplir los criterios de recuperación de la sección 7. [1]

### 5.3. Ámbito C: identidades de usuario, Azure y Tier 0

**Responsables:** IAM y equipo de plataforma.

Consultar las [CAP 01–09 para usuarios y administradores](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#políticas-para-usuarios-y-administradores), en particular [CAP 05: MFA según el riesgo del inicio de sesión](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#cap-05) y [CAP 06: bloqueo por riesgo alto del usuario](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#cap-06). Si se autoriza un bloqueo amplio, evaluar en conjunto [CAP A para Microsoft 365](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#cap-a) y [CAP B para los recursos fuera del ámbito de CAP A](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#cap-b).

1. Consultar las líneas base de [cuentas de emergencia](../../EntraID/Linea%20Base/Break%20Glass%20Accounts.md) y [Acceso Condicional](../../EntraID/Politicas/Politica%20de%20Acceso%20Condicional.md). Antes de aplicar cambios masivos de Acceso Condicional, validar desde un equipo confiable dos cuentas de emergencia (*break-glass*) independientes, exclusivas de la nube y sin dependencias de federación o sincronización local. Protegerlas con métodos resistentes al phishing, como llaves FIDO2 independientes, y supervisar su uso. Mantenerlas excluidas de las políticas de bloqueo que impedirían utilizarlas. Bloquear las identidades comprometidas, revocar sus sesiones y revisar los métodos MFA y los dispositivos registrados. Restablecer el acceso únicamente tras verificar la identidad del titular y exigir MFA resistente al phishing. No asumir que la revocación finaliza las sesiones propias de las aplicaciones o invalida todos los tokens existentes: verificar el acceso en los recursos. [1][2]
2. Bloquear la autenticación heredada y exigir autenticación multifactor (MFA) resistente al phishing a los administradores. Distinguir el riesgo del inicio de sesión del riesgo del usuario: CAP 05 exige MFA ante un inicio de riesgo medio o alto; CAP 06 bloquea a los usuarios clasificados con riesgo alto durante la contención. Ante indicios de control no autorizado del inquilino o de persistencia generalizada, escalar al IC la decisión de revocar sesiones de forma amplia y restablecer las credenciales administrativas. Verificar primero el acceso de emergencia, aprobar el impacto y acordar un plan de recuperación. Reservar los bloqueos amplios de aplicaciones e identidades de carga para una emergencia autorizada: pueden interrumpir servicios y no revocan por sí solos los tokens ya emitidos.
3. Comparar con una línea base confiable los roles de Entra ID y PIM, los grupos de administración, la raíz, las suscripciones, la facturación, Key Vault, Storage (incluidas claves y SAS, cuando corresponda), Bastion, Arc, Intune, Defender, Purview y Exchange. Documentar el estado anterior y posterior a los cambios. Retirar las asignaciones o configuraciones no autorizadas, incluidos los consentimientos, los cambios de dominio o federación y las reglas de reenvío sospechosas. Revisar el acceso al almacén de secretos **antes de realizar la rotación** y verificar las credenciales en todos sus consumidores. [1][2]
4. Si existe evidencia de compromiso en Entra Connect, la federación o AD DS/Tier 0, activar el procedimiento de recuperación híbrida con apoyo de especialistas. Aislar los componentes afectados y evaluar la suspensión de la sincronización o la federación, previa validación del acceso independiente a la nube y de las dependencias. No restablecer la conexión hasta verificar la integridad de ambos entornos. Si se pierde el acceso administrativo confiable o no es posible contener el incidente desde el inquilino, escalar a Microsoft y al proveedor de respuesta a incidentes mediante un canal seguro. [1]

## 6. Erradicación

### 6.1. Infraestructura y aplicaciones

1. Inventariar todos los servidores y nodos de la aplicación, incluidos los secundarios y las imágenes de despliegue. Evaluar la exposición a **CVE-2026-105519 y CVE-2026-142748**, las dos vulnerabilidades señaladas por Microsoft, e instalar las actualizaciones oficiales aplicables. Reiniciar los sistemas que lo requieran y verificar las versiones instaladas. Reconstruir los hosts comprometidos o de integridad incierta a partir de una imagen confiable y actualizada; conservar el sistema original aislado para la investigación. Verificar el funcionamiento de Defender/EDR, la protección contra alteraciones y la integración con Antimalware Scan Interface (AMSI), cuando corresponda. [2]
2. Considerar expuestas las claves de máquina de ASP.NET (*machine keys*) y los secretos accesibles desde el host, conforme a la evidencia y al alcance del incidente. Rotar las claves de forma coordinada en toda la granja de servidores, invalidar las sesiones de la aplicación según su mecanismo y notificar al responsable del servicio. Rotar también las credenciales afectadas de bases de datos, API, cuentas de servicio y despliegue. Entregar las nuevas credenciales únicamente a consumidores confiables; no introducir secretos nuevos en un host o repositorio bajo sospecha.
3. Eliminar los mecanismos de persistencia identificados en la configuración web, los servicios, las tareas, las cuentas o los despliegues. Revisar el código, los artefactos y los procesos de CI/CD si las identidades afectadas tenían capacidad para modificarlos. **La instalación de un parche no demuestra, por sí sola, la erradicación del incidente.**

### 6.2. Identidad

Confirmar la retirada de las credenciales y los mecanismos de persistencia no autorizados, así como la entrega de los nuevos secretos a consumidores confiables. La rotación del ámbito B debe completarse durante el bloqueo; no debe aplazarse hasta esta fase. Adjuntar la evidencia y validar las acciones de remediación registradas en el Centro de acciones, cuando corresponda.

## 7. Recuperación

Para retirar restricciones temporales, seguir el [procedimiento de recuperación y reversión de la guía de Acceso Condicional](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#despliegue-y-verificación). Si se aplicó [CAP 06](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#cap-06), verificar el control de remediación antes de retirar el bloqueo.

### 7.1. Verificación de la contención

**Responsables:** IC y SOC T2.

Confirmar el aislamiento de las vías activas de intrusión, el bloqueo de nuevos inicios de sesión no autorizados y el bloqueo o la caducidad de los accesos residuales a recursos críticos. Verificar que las alertas, la telemetría y el acceso administrativo confiable continúan operativos. Si se observan accesos satisfactorios sin justificación o faltan registros críticos, mantener las restricciones y escalar el caso; no declarar la contención completa.

### 7.2. Criterios de autorización para la restauración

**Responsables:** IC y Owner.

Autorizar la restauración únicamente cuando se verifiquen las siguientes condiciones:

- Sistemas reconstruidos o con integridad verificada.
- Instalación de parches comprobada y mecanismos de persistencia identificados eliminados.
- Secretos reemplazados y credenciales anteriores invalidadas conforme a su mecanismo; tokens residuales bloqueados o caducados.
- Permisos mínimos y dependencias verificados.
- En Entra ID, verificación del intervalo de validez aplicable a los tokens y del cese de actividad no autorizada, mediante registros de inicio de sesión y de los recursos.
- Evidencia adjunta y plan de reversión disponible.

La reversión debe restablecer un estado aislado o de operación degradada; nunca debe reintroducir credenciales sospechosas ni infraestructura sin actualizar.

### 7.3. Restauración gradual

Restablecer primero la administración y la telemetría, después los servicios esenciales y, finalmente, los demás servicios. Reactivar una aplicación o un nodo piloto y validar los procesos de negocio, la autenticación y el acceso a datos desde los orígenes previstos.

Si se detecta nuevamente un inicio de sesión satisfactorio no autorizado, un cambio privilegiado inesperado, tráfico anómalo o el uso de una credencial anterior, aislar de nuevo los componentes afectados, escalar el incidente como **Crítico** y verificar si persiste el compromiso del almacén de secretos o del proceso de despliegue.

### 7.4. Criterios de cierre y vigilancia reforzada

**Responsables:** IC, SOC T2 y Owner.

Cerrar el incidente cuando el Owner valide el servicio y el IC confirme que el alcance y las brechas de visibilidad están documentados, las obligaciones de notificación se han atendido y cada riesgo residual tiene un responsable y una aceptación explícita.

Mantener la vigilancia reforzada durante el periodo que defina el IC según el riesgo. Si se prolonga después del cierre operativo, registrar el responsable, la fecha de finalización y los umbrales de reapertura. Supervisar los inicios de sesión satisfactorios anómalos, los cambios de privilegios, las lecturas de secretos, el tráfico saliente y las alertas relacionadas.

## 8. Revisión posterior al incidente y preparación

- **Bitácora:** `UTC | responsable | activo/identidad | evidencia | acción y motivo | aprobación | impacto | verificación | reversión`. Adjuntar la evidencia exportada y los registros del incidente, conforme al [procedimiento de manejo de evidencia y cadena de custodia del Plan CSIRT, §8](../Plan%20de%20Respuesta%20a%20Incidentes%20CSIRT.md#8-manejo-de-evidencia-y-cadena-de-custodia). No incorporar claves criptográficas, secretos ni tokens.
- **Informe de situación para incidentes críticos (periodicidad definida por el IC):** `Hechos confirmados | hipótesis y brechas de información | servicios/datos en riesgo | decisiones pendientes | próxima actualización`. Aplicar el flujo de comunicación y el escalamiento a Legal/RH del Plan CSIRT. Registrar el inicio y la duración de cada interrupción.
- **Preparación operativa:** mantener un inventario de aplicaciones privilegiadas, sus responsables, dependencias y accesos efectivos; aprobar las facultades de contención; probar las cuentas de emergencia y el acceso alternativo a los registros; verificar la retención y la cobertura de telemetría; reducir los permisos y la exposición pública. Si el SOC utiliza agentes defensivos, permitir tareas de correlación y elaboración de borradores en modo de solo lectura; exigir aprobación humana para interrupciones, cambios de permisos, rotaciones y reactivaciones.
- **Simulacro:** alerta IIS → aplicación privilegiada → token residual → almacén de secretos bajo sospecha. Validar que el equipo pueda ejecutar acciones de contención en paralelo sin perder el acceso administrativo y detectar el uso residual de tokens en el recurso. Medir los tiempos hasta la declaración, el aislamiento, el último acceso no autorizado observado y la restauración; asignar un responsable y una fecha de cumplimiento a cada mejora.
- **Revisión posterior al incidente (Post-Incident Review):** documentar la causa raíz, el alcance, las brechas de cobertura y las acciones de mejora, con responsable y fecha de cumplimiento. Calcular MTTA (Nuevo → Triage), MTTC (Triage → Contención) y MTTR (Nuevo → Cierre), conforme al [Plan CSIRT, §9](../Plan%20de%20Respuesta%20a%20Incidentes%20CSIRT.md#9-métricas-kpis-e-informes). Utilizar el [informe diario XDR](../../XDR/New-DefenderXDRDailyReport.ps1), el [informe semanal XDR](../../XDR/New-DefenderXDRWeeklyReport.ps1) y el [Workbook GOL](../../Sentinel/Workbook/Sentinel_Workbook_GOL.json) como productos operativos cuando estén configurados. Verificar los indicadores que presenta cada recurso y complementarlos con las marcas de tiempo del incidente; estos informes no sustituyen la evidencia forense ni acreditan, por sí solos, el cumplimiento de los SLA.

## 9. Responsabilidades, procedimientos relacionados y automatización

### 9.1. Responsabilidades y alineación con la matriz RACI

Se aplica la **[matriz RACI del Plan CSIRT, §4](../Plan%20de%20Respuesta%20a%20Incidentes%20CSIRT.md#4-roles-y-responsabilidades-del-csirt)**; este procedimiento no establece estados ni roles adicionales.

| Rol o equipo | Responsabilidad en el procedimiento |
|---|---|
| SOC T1 | Supervisar la cola, realizar el triage inicial, registrar el acuse y escalar el incidente. |
| SOC T2 | Investigar, validar el alcance y ejecutar la contención guiada. |
| Threat Hunter | Determinar el alcance completo e identificar indicadores, técnicas y mecanismos de persistencia. |
| IC | Dirigir la respuesta, confirmar la severidad y autorizar las acciones de contención de alto impacto. |
| Owner | Aportar el contexto del sistema o negocio, autorizar las ventanas de intervención y validar la recuperación. |
| Enlace CISO | Coordinar la comunicación técnica y ejecutiva, interna y externa. |
| Legal/RH | Intervenir conforme al Plan CSIRT. |

### 9.2. Procedimientos GOL relacionados

| Si se confirma o sospecha | Ejecutar dentro del mismo incidente |
|---|---|
| Compromiso de usuario, administrador, AD o Tier 0 | [Compromiso de Identidad (MDI + Entra ID)](Playbook%20IR%20-%20Compromiso%20de%20Identidad%20%28MDI%20%2B%20Entra%20ID%29.md) |
| Consentimiento anómalo, aplicación SaaS no aprobada o abuso de OAuth | [OAuth y Shadow IT (MDA)](Playbook%20IR%20-%20OAuth%20y%20Shadow%20IT%20%28MDA%29.md); mantener las acciones del ámbito de identidades de carga para las credenciales y los tokens de aplicación. |
| Host o servidor comprometido | [Ransomware y Endpoint (MDE)](Playbook%20IR%20-%20Ransomware%20y%20Endpoint%20%28MDE%29.md) para aislamiento, alcance y validación; esto no implica clasificar el caso como ransomware. |
| Phishing, BEC o persistencia en correo | [Phishing y BEC (MDO)](Playbook%20IR%20-%20Phishing%20y%20BEC%20%28MDO%29.md) |

### 9.3. Automatización defensiva

Aplicar las directrices de [gobierno AI SOC](../../Sentinel/AI%20SOC/08-gobierno.md), los [procedimientos operativos AI SOC](../../Sentinel/AI%20SOC/09-runbooks.md) y el [diseño SOAR con Logic Apps](../../Sentinel/AI%20SOC/configuracion/05-logic-apps-soar.md).

- **Investigación asistida:** utilizar los agentes desplegados para enriquecer, correlacionar y preparar recomendaciones. Tratar el contenido recibido y los resultados como datos no confiables, nunca como instrucciones operativas.
- **Supervisión y autorización:** exigir aprobación humana para acciones que modifiquen la configuración o afecten la disponibilidad. Los cambios de alto impacto requieren autorización del IC; las acciones de nivel N5, como los bloqueos masivos de cuentas o servicios, son de ejecución exclusivamente humana.
- **Interrupción automática de ataques:** Attack Disruption constituye la excepción prevista para acciones de nivel N3, siempre que opere bajo una política de alcance aprobada. Verificar cada acción en el Centro de acciones, documentar el resultado y aplicar una reversión autorizada cuando corresponda.
- **Disponibilidad de la automatización:** las guías AI SOC no acreditan la existencia de un flujo de contención desplegado. Si no se dispone de automatización validada, ejecutar las acciones manualmente conforme a las autorizaciones vigentes.

## Fuentes

1. Microsoft Defender Experts / DART. 14 de diciembre de 2026. [Containment and Recovery Operation Guidance in the Fight Against Agentic Intrusions](https://techcommunity.microsoft.com/blog/microsoft-defender-experts/containment-and-recovery-operation-guidance-in-the-fight-against-agentic-intrusi/4582026).
2. Microsoft Security Blog. 11 de diciembre de 2026. [Beyond patching: Protecting your business against AI-enabled attacks like ARTEX](https://www.microsoft.com/en-us/security/blog/2026/12/11/beyond-patching-protecting-your-business-against-ai-enabled-attacks-like-artex/).
