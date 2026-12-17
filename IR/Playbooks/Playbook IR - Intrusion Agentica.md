# Playbook IR - Intrusión agéntica

**Proyecto GOL 2026 — Marco SecOps Microsoft Defender XDR**

**Pilares:** XDR, MDE, Entra ID, MDA y MDI; MDO si hay señales de correo; Sentinel si hay telemetría conectada.

**Estado:** pendiente de validación en simulacro · **Propietario, guardia y canal fuera de banda:** consultar el [Plan CSIRT, §7 y Anexo B](../Plan%20de%20Respuesta%20a%20Incidentes%20CSIRT.md).

---

## 1. Escenario y alcance

Un servidor ASP.NET/IIS expuesto genera una alerta de posible compromiso. Poco después, una aplicación de Entra registra actividad anómala y aparecen cambios en permisos o accesos a secretos de Azure. Son señales que pueden corresponder a una sola intrusión o a eventos independientes: correlacionarlas sin esperar a confirmar la secuencia completa. Microsoft observó campañas habilitadas por IA que alcanzaron acceso privilegiado en menos de tres horas; **no esperar a atribuir la actividad a ARTEX ni a demostrar que se usó IA**. [1][2]

## 2. Indicadores / disparadores

- Actividad IIS/WAF anómala junto con procesos, accesos a credenciales o conexiones salientes inesperadas en MDE.
- Nuevas credenciales, propietarios, permisos de API, consentimientos o roles no autorizados, o actividad atípica de service principals e identidades administradas.
- Lecturas anómalas de secretos o datos, indicios de movimiento lateral al entorno híbrido, o cambios que degradan la visibilidad de seguridad.

## 3. Severidad sugerida

**La fuente de verdad para severidades, escalamiento y SLA es el [Plan CSIRT, §§4–7](../Plan%20de%20Respuesta%20a%20Incidentes%20CSIRT.md).** SOC T1 propone la severidad y el Incident Commander (IC) la confirma y documenta cambios.

| Severidad GOL | Aplicación al escenario | MTTA / MTTC / MTTR (Plan §5) |
|---|---|---|
| **Crítico** | Compromiso confirmado o indicios sólidos de control de una identidad privilegiada, del tenant, de Tier 0 o del repositorio de secretos; exfiltración o propagación activa con impacto crítico. Escalar de inmediato de T1 a IC. | ≤ 15 min / ≤ 1 h / ≤ 8 h |
| **Alto** | Compromiso confirmado de un host o identidad sin indicios de acceso privilegiado ni propagación crítica. T1 → T2 → IC. | ≤ 30 min / ≤ 4 h / ≤ 24 h |

Aplicar las categorías **Medio** o **Bajo** conforme al Plan CSIRT, cuando corresponda. Derivar a gestión de vulnerabilidades las exposiciones sin indicios de compromiso y realizar una revisión retrospectiva. La ausencia de registros no demuestra que no haya habido una intrusión. Escalar al IC cuando una brecha de visibilidad impida determinar el alcance o verificar la contención.

## 4. Detección y análisis

Abrir o correlacionar el incidente en la [cola de Defender XDR](https://security.microsoft.com/incidents), punto primario de trabajo GOL. Enlazar los ID de Sentinel y otros casos relacionados, sin abrir un incidente maestro por cada frente. Registrar las marcas UTC según los estados GOL: **Nuevo → Triage → Investigación/Análisis → Contención → Erradicación → Recuperación → Cierre → Post-Incident Review**.

| Ventana orientativa desde T0 (primera alerta creíble) | Responsable | Acción y evidencia de salida |
|---|---|---|
| **0–15 min** | SOC T1 / IC | Acusar, proponer severidad, correlacionar incidentes/entidades, escalar Crítico y activar puente seguro. Registrar host, usuario, `appId`, ID de objeto del service principal, recurso y hora UTC. Si hay ataque activo, iniciar contención preautorizada sin esperar al siguiente intervalo. |
| **15–60 min** | SOC T2 + Threat Hunter + equipos técnicos | En paralelo: preservar telemetría, contener infraestructura e identidades afectadas, validar acceso de emergencia y delimitar alcance. Confirmar la efectividad en el recurso destino. |
| **60–180 min** | IC + SOC T2 + Owner | Revisar actividad residual, privilegios y accesos efectivos; confirmar rotaciones y decidir si se amplía la contención. Entregar inventario: **confirmado / sospechoso / sin indicios con cobertura / sin visibilidad**. |

Estas ventanas no sustituyen los SLA del Plan ni cambian su medición por transiciones. Si los tokens residuales siguen habilitando acceso y no pueden bloquearse en el recurso, documentar que la contención sigue pendiente y escalar el riesgo de incumplimiento; **no marcarla como lograda para cumplir el SLA**.

### Artefactos GOL para investigar y verificar

| Frente | Artefactos existentes | Aplicación al incidente |
|---|---|---|
| **XDR / IR** | [Paquete KQL IR](../Paquete%20KQL%20IR%20-%20Advanced%20Hunting.md): 1.1–1.2, 2.4–2.5, 3.3–3.5 y 4.1–4.3 | Correlacionar alertas y entidades; pivotar por dispositivo/IP; investigar consentimiento, inicios humanos y verificar aislamiento y recurrencia. El resultado de 4.1 no prueba que cesó el uso de tokens de aplicación. |
| **MDE / IIS** | [Paquete KQL MDE](../../MDE/Paquete%20KQL%20MDE%20-%20Advanced%20Hunting.md) y [guía del reporte de vulnerabilidades](../../MDE/Scripts/Instrucciones%20-%20New-DefenderVulnerabilityReport.md) | Buscar persistencia en tareas/servicios y conexiones anómalas. Usar el reporte para priorizar exposición; verificar las actualizaciones oficiales aplicables y su instalación por separado. |
| **Entra ID / MDA** | [Paquete KQL Entra ID](../../EntraID/Paquete%20KQL%20EntraID%20-%20Advanced%20Hunting.md), §§2, 6.2 y 7.3; [Paquete KQL MDA](../../MDA/Paquete%20KQL%20MDA%20-%20Advanced%20Hunting.md), consultas OAuth | Revisar inicios de identidades de carga, actividad del service principal, nuevos consentimientos y permisos de riesgo. Completar con auditoría de Entra y registros del recurso: emisión de token y acceso efectivo son eventos distintos. |
| **MDI / MDO** | [Paquete KQL MDI](../../MDI/Paquete%20KQL%20MDI%20-%20Advanced%20Hunting.md), §§1 y 7; [Paquete KQL MDO](../../MDO/Paquete%20KQL%20MDO%20-%20Advanced%20Hunting.md), si hay indicios de correo | Buscar alertas AD y movimiento lateral. Si hay correo implicado, seguir la ruta MDO y usar IR 2.7–2.8/3.2 para destinatarios, clics, reenvíos y delegaciones. |
| **Sentinel / DHCP-DNS** | [Guía operativa](../../Sentinel/Guia%20Operativa/guia_operativa_microsoft_sentinel.md), [hunting por IP](../../Sentinel/Hunting/06_investigation_ip_timeline.kql) y [notebooks DHCP/DNS](../../Sentinel/Notebooks/README.md) | Si hay datos DHCP/DNS ingeridos y funciones de normalización publicadas, reconstruir IP/MAC/host/dominio. Esto no sustituye WAF/IIS, auditoría Azure ni registros de aplicaciones. |

Para cada consulta registrar superficie (Advanced Hunting o workspace de Sentinel), ventana UTC, filtros, tablas disponibles, resultados y evidencia exportada. Validar esquema, conectores, permisos y retención antes de interpretar cero resultados.

### Evidencia y búsqueda (en paralelo a la contención)

- **Host y red:** IIS, WAF/proxy, firewall, DNS, EDR y eventos Windows. Buscar tráfico web anómalo coincidente con procesos o conexiones inesperados, cambios de configuración y acceso a credenciales. Preservar registros y, cuando sea seguro y útil, memoria o instantáneas antes de reiniciar o reconstruir. No retrasar el aislamiento urgente por una captura extensa.
- **Identidad:** auditoría y registros de inicio de sesión de Entra para usuarios, service principals e identidades administradas. Revisar cambios no autorizados en credenciales, propietarios, permisos de aplicación, consentimientos, asignaciones de roles, métodos MFA y Acceso Condicional. Revisar App Governance si está disponible; no esperar licencias para contener.
- **Planos de control y datos:** Azure Activity Log para cambios administrativos; registros diagnósticos de Key Vault y Storage, auditoría de Microsoft 365 y de los recursos destino para accesos efectivos. No confundir ausencia de auditoría del plano de datos con ausencia de lecturas o descargas.
- **Correlación:** empezar por las 24 h previas a T0 y ampliar hacia atrás hasta un estado conocido confiable, según retención y hallazgos. Cruzar hora UTC, identidad, ID de objeto, IP, recurso, operación e ID de correlación cuando esté disponible. Marcar vacíos de telemetría. Preservar originales en almacenamiento restringido e inmutable cuando sea posible, con hash cuando aplique y cadena de custodia. No copiar secretos al caso.

## 5. Contención

Consultar el [índice de la guía GOL de Acceso Condicional para intrusión agéntica](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#índice) para ver la descripción, configuración y validación de las 14 políticas de DART. Antes de activar un control, seguir el [procedimiento de despliegue y verificación](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#despliegue-y-verificación). Elegir los controles según el frente afectado; las [CAP A–C](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#políticas-de-emergencia) se reservan para una emergencia autorizada.

El **IC** autoriza acciones de alto impacto. SOC T2 ejecuta la contención guiada con Entra/Azure, infraestructura y aplicaciones desde estaciones administrativas confiables. El **Owner** valida dependencias, ventanas y recuperación. Revisar el [Action Center](https://security.microsoft.com/action-center) para no duplicar ni revertir acciones AIR/Attack Disruption aplicadas; comprobar su alcance y resultado real. Si el tenant no es confiable, usar el canal fuera de banda y escalar con el Enlace CISO. Aplicar la matriz de comunicación y el escalamiento a Legal/RH del Plan CSIRT.

### A. ASP.NET / IIS · Infraestructura, redes y SOC T2

1. Retirar del balanceador y aislar mediante EDR o controles de red el host sospechoso; mantener un canal forense autorizado. Si el aislamiento total no es viable, restringir entrada y salida, documentar el riesgo y revisar pronto. WAF y restricciones de red son medidas temporales, no sustitutos de actualizaciones.

### B. Identidades de aplicación en Entra · IAM + dueño de la aplicación

Consultar [CAP W01: bloqueo desde redes maliciosas](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#cap-w01), [CAP W02: bloqueo por riesgo alto](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#cap-w02) y, para una emergencia autorizada, [CAP C: bloqueo amplio de identidades de carga](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#cap-c). Verificar primero el [alcance de las identidades de carga](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#alcance-de-las-identidades-de-carga).

1. Identificar la aplicación, los registros y los principales de servicio (*service principals*) afectados. Revisar sus propietarios, consumidores, credenciales, permisos de API concedidos, consentimientos y asignaciones efectivas de control de acceso basado en roles (RBAC). Si se confirma el compromiso o el riesgo alto de una aplicación, ejecutar estas acciones como parte del mismo cambio, **en este orden**: (a) impedir el inicio de sesión en **Enterprise applications**; (b) desactivar el registro en **App registrations** si está bajo control de la organización. Registrar la hora UTC en que se confirmó el último bloqueo. Si la aplicación es externa o multiinquilino, bloquear el principal de servicio local según corresponda, restringir el acceso en el recurso de destino y coordinar la respuesta con el proveedor. No dar por hecho que la organización controla el registro original. [1]
2. Durante la interrupción, retirar credenciales comprometidas y no reconocidas, reemplazar los secretos de cliente de la app afectada y revisar certificados y credenciales federadas. Retirar propietarios, consentimientos y roles no autorizados; validar los permisos efectivos, no solo los declarados en el registro. Preferir identidad administrada para cargas compatibles, federación o certificados frente a secretos de larga duración. Verificar primero el almacén de secretos y su acceso efectivo.
3. **Los tokens de acceso ya emitidos pueden seguir funcionando** aunque se desactive la app o se roten secretos. No asumir invalidación inmediata por CAE (evaluación continua de acceso). Restringir también en los recursos destino cuando sea viable, verificar allí las operaciones que aún tienen éxito y aplicar Acceso Condicional de identidades de carga donde exista cobertura, como complemento. [1]
4. Mantener la aplicación deshabilitada **al menos 90 minutos**, según la referencia operativa de DART, desde que se confirmó el bloqueo. Ampliar si la vida útil efectiva de los tokens es mayor, no se puede demostrar el bloqueo de nuevas emisiones o persiste actividad. Los 90 minutos **no autorizan por sí solos** la reactivación. [1]

### C. Identidad humana, Azure y Tier 0 · IAM + plataforma

Consultar las [CAP 01–09 para usuarios y administradores](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#políticas-para-usuarios-y-administradores), en particular [CAP 05: MFA según el riesgo del inicio de sesión](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#cap-05) y [CAP 06: bloqueo por riesgo alto del usuario](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#cap-06). Si se autoriza un bloqueo amplio, evaluar en conjunto [CAP A para Microsoft 365](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#cap-a) y [CAP B para los recursos fuera del ámbito de CAP A](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#cap-b).

1. Consultar las líneas base de [cuentas de emergencia](../../EntraID/Linea%20Base/Break%20Glass%20Accounts.md) y [Acceso Condicional](../../EntraID/Politicas/Politica%20de%20Acceso%20Condicional.md). Validar desde un equipo confiable dos cuentas de emergencia (*break-glass*) independientes, protegidas con llaves FIDO y monitorizadas, antes de cambios masivos de Acceso Condicional. Mantener el acceso de emergencia probado y fuera de las políticas de bloqueo que impedirían usarlo. Bloquear identidades comprometidas, revocar sesiones y revisar métodos MFA y dispositivos registrados, restaurando acceso con identidad verificada y MFA resistente al phishing. No dar por terminadas sesiones propias de apps o tokens existentes: verificar en los recursos. [1][2]
2. Bloquear la autenticación heredada y exigir autenticación multifactor (MFA) resistente al phishing a los administradores. Distinguir el riesgo del inicio de sesión del riesgo del usuario: CAP 05 exige MFA ante un inicio de riesgo medio o alto; CAP 06 bloquea a los usuarios clasificados con riesgo alto durante la contención. Ante indicios de control no autorizado del inquilino o de persistencia generalizada, escalar al IC la decisión de revocar sesiones de forma amplia y restablecer las credenciales administrativas. Verificar primero el acceso de emergencia, aprobar el impacto y acordar un plan de recuperación. Reservar los bloqueos amplios de aplicaciones e identidades de carga para una emergencia autorizada: pueden interrumpir servicios y no revocan por sí solos los tokens ya emitidos.
3. Comparar con una base confiable: roles de Entra y PIM, grupos de administración, raíz, suscripciones, facturación, Key Vault, Storage (incluidas claves y SAS si aplican), Bastion, Arc, Intune, Defender, Purview y Exchange. Documentar antes/después y retirar asignaciones o configuraciones no autorizadas, incluidos consentimientos, cambios de dominio/federación y reglas de reenvío sospechosas. Revisar acceso al almacén de secretos **antes de rotar** y seguir las credenciales hasta sus consumidores. [1][2]
4. Si hay evidencia en Entra Connect, federación o AD DS/Tier 0, activar el procedimiento de recuperación híbrida con especialistas. Aislar componentes afectados y evaluar si se debe pausar sincronización o federación; antes, validar acceso cloud independiente y dependencias. No reconectar hasta verificar integridad de ambos planos. Si se pierde acceso administrativo confiable o no se puede contener desde el tenant, escalar a Microsoft y al proveedor de IR por un canal seguro. [1]

## 6. Erradicación

**Infraestructura y aplicaciones.**

1. Inventariar todos los servidores y nodos de la aplicación, incluidos secundarios e imágenes de despliegue. Aplicar las actualizaciones oficiales que correspondan a **ambas** vulnerabilidades destacadas por Microsoft y verificar versiones tras reinicio. En hosts comprometidos o de integridad incierta, reconstruir desde imagen confiable y parcheada; conservar el original aislado para investigación. Validar Defender/EDR, protección contra manipulación y AMSI donde aplique. [2]
2. Considerar expuestas las claves de máquina de ASP.NET (*machine keys*) y los secretos accesibles desde el host según evidencia y alcance. Rotar las claves de forma coordinada en toda la granja, invalidar sesiones de la aplicación según su mecanismo y avisar al dueño de servicio. Rotar también credenciales afectadas de bases de datos, APIs, cuentas de servicio y despliegue. Entregar reemplazos solo a consumidores confiables; no introducir secretos nuevos en un host o repositorio bajo sospecha.
3. Eliminar la persistencia identificada en configuración web, servicios, tareas, cuentas o despliegues. Revisar código, artefactos y CI/CD si podían modificarse con las identidades afectadas. **Parche instalado ≠ incidente erradicado.**

**Identidad.** Confirmar que fueron retiradas las credenciales y vías de persistencia no autorizadas, y que los secretos nuevos se entregaron a consumidores confiables. No aplazar la rotación del frente B: debe hacerse durante el bloqueo. Adjuntar evidencia y validar remediaciones registradas en Action Center cuando apliquen.

## 7. Recuperación

Para retirar restricciones temporales, seguir el [procedimiento de recuperación y reversión de la guía de Acceso Condicional](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#despliegue-y-verificación). Si se aplicó [CAP 06](../../EntraID/Politicas/Intrusion%20Agentica/Acceso%20Condicional%20para%20intrusi%C3%B3n%20ag%C3%A9ntica.md#cap-06), verificar el control de remediación antes de retirar el bloqueo.

**Verificación de la contención (IC y SOC T2).** Confirmar que se aislaron las vías activas de intrusión, se bloquearon los nuevos inicios de sesión no autorizados y los accesos residuales a recursos críticos se bloquearon o caducaron. Verificar que las alertas, la telemetría y el acceso administrativo confiable siguen operativos. Si se observan accesos exitosos sin explicación o faltan registros críticos, mantener las restricciones y escalar; no declarar la contención completa.

**Puerta 2 — Listo para restaurar (IC + Owner).** Sistemas reconstruidos o de integridad verificada; parches comprobados; persistencia identificada eliminada; secretos reemplazados y anteriores invalidados según su mecanismo; permisos mínimos y dependencias verificadas. Para Entra, comprobar además el intervalo aplicable de tokens y el cese de actividad no autorizada a partir de registros de inicio y de los recursos. Adjuntar evidencia y plan de reversión. La reversión vuelve a un estado aislado o degradado, nunca a credenciales sospechosas ni infraestructura sin actualizar.

**Restauración en anillos.** Recuperar primero administración y telemetría, luego servicios esenciales y después el resto. Reactivar una app o nodo piloto; verificar pruebas de negocio, autenticación y acceso a datos desde orígenes previstos. Si reaparece un inicio exitoso no autorizado, un cambio privilegiado inesperado, tráfico anómalo o el uso de una credencial antigua, volver a aislar, escalar como Crítico y revisar si el almacén de secretos o el despliegue sigue comprometido.

**Puerta 3 — Cierre (IC + SOC T2 + Owner).** Cerrar cuando el Owner valide el servicio y el IC confirme que el alcance y las brechas de visibilidad están documentados, las obligaciones de notificación se atendieron y cada riesgo residual tiene dueño y aceptación explícita. Mantener vigilancia reforzada durante la ventana que defina el IC según riesgo; si continúa tras el cierre operativo, dejar dueño, fecha de término y umbrales de reapertura. Buscar inicios exitosos anómalos, cambios de privilegios, lecturas de secretos, tráfico saliente y alertas relacionadas.

## 8. Post-incidente y preparación

- **Bitácora:** `UTC | responsable | activo/identidad | evidencia | acción y motivo | aprobación | impacto | verificación | reversión`. Incluir evidencias exportadas y registros del incidente; no guardar llaves ni tokens.
- **Parte de incidente Crítico (cadencia definida por el IC):** `Hechos confirmados | hipótesis y vacíos | servicios/datos en riesgo | decisiones pendientes | próxima actualización`. Aplicar el flujo de comunicación y el escalamiento a Legal/RH del Plan CSIRT. Registrar inicio y duración de cada interrupción.
- **Antes del incidente:** mantener inventario de apps privilegiadas y sus dueños, dependencias y accesos efectivos; aprobar autoridad de contención; probar cuentas de emergencia y acceso alterno a registros; verificar retención y cobertura; reducir permisos y exposición pública. Si el SOC usa agentes defensivos, permitir correlación y borradores de solo lectura; exigir aprobación humana para interrupciones, cambios de permisos, rotaciones y reactivaciones.
- **Simulacro:** alerta IIS → app privilegiada → token residual → almacén de secretos bajo sospecha. Validar si el equipo puede contener en paralelo sin perder acceso administrativo y si detecta el uso residual en el recurso. Medir tiempo a declaración, a aislamiento, al último acceso no autorizado observado y a restauración; asignar dueño y fecha a cada mejora.

- **Post-Incident Review:** documentar causa raíz, alcance, brechas de cobertura, acciones de mejora con dueño y fecha; calcular MTTA (Nuevo → Triage), MTTC (Triage → Contención) y MTTR (Nuevo → Cierre) según el Plan. Usar el [reporte diario XDR](../../XDR/New-DefenderXDRDailyReport.ps1), el [reporte semanal XDR](../../XDR/New-DefenderXDRWeeklyReport.ps1) y el [Workbook GOL](../../Sentinel/Workbook/Sentinel_Workbook_GOL.json) como salidas operativas cuando estén configurados. Verificar qué KPI expone cada artefacto y complementar con las marcas del caso; no son fuentes forenses ni confirman por sí mismos los SLA.

## 9. Roles involucrados (RACI) y enlaces

Se aplica la **RACI del Plan CSIRT §4**; no se crean estados ni roles paralelos. SOC T1 acusa y escala; SOC T2 investiga y ejecuta; Threat Hunter amplía alcance y valida persistencia; IC autoriza; Owner valida la vuelta a operación; Enlace CISO coordina comunicación y Legal/RH interviene según el Plan.

### Derivación a playbooks GOL

| Si se confirma o sospecha | Ejecutar dentro del mismo incidente |
|---|---|
| Compromiso de usuario, administrador, AD o Tier 0 | [Compromiso de Identidad (MDI + Entra ID)](Playbook%20IR%20-%20Compromiso%20de%20Identidad%20%28MDI%20%2B%20Entra%20ID%29.md) |
| Consentimiento anómalo, app SaaS no aprobada o abuso OAuth | [OAuth y Shadow IT (MDA)](Playbook%20IR%20-%20OAuth%20y%20Shadow%20IT%20%28MDA%29.md); mantener el frente de identidades de carga para credenciales y tokens de aplicación. |
| Host o servidor comprometido | [Ransomware y Endpoint (MDE)](Playbook%20IR%20-%20Ransomware%20y%20Endpoint%20%28MDE%29.md) para aislamiento, alcance y validación; esto no implica clasificar el caso como ransomware. |
| Phishing, BEC o persistencia en correo | [Phishing y BEC (MDO)](Playbook%20IR%20-%20Phishing%20y%20BEC%20%28MDO%29.md) |

### Automatización defensiva

Seguir [Gobierno AI SOC](../../Sentinel/AI%20SOC/08-gobierno.md), [runbooks AI SOC](../../Sentinel/AI%20SOC/09-runbooks.md) y [diseño SOAR con Logic Apps](../../Sentinel/AI%20SOC/configuracion/05-logic-apps-soar.md). Si se han desplegado, usar agentes para enriquecer, correlacionar y preparar recomendaciones; tratar resultados y contenido entrante como datos no confiables. Bloqueos amplios, cambios de permisos, rotaciones y reactivaciones requieren autorización humana del IC. Attack Disruption nativo es la excepción preconfigurada del gobierno GOL: verificar en Action Center, documentar y aplicar reversión autorizada si procede. Las guías AI SOC no implican que exista un flujo de contención desplegado; si no hay automatización, ejecutar manualmente.

## Fuentes

1. Microsoft Defender Experts / DART, 14 dic. 2026, [Containment and Recovery Operation Guidance in the Fight Against Agentic Intrusions](https://techcommunity.microsoft.com/blog/microsoft-defender-experts/containment-and-recovery-operation-guidance-in-the-fight-against-agentic-intrusi/4582026#community-4582026-toc-hId--876280001).
2. Microsoft Security Blog, 11 dic. 2026, [Beyond patching: Protecting your business against AI-enabled attacks like ARTEX](https://www.microsoft.com/en-us/security/blog/2026/12/11/beyond-patching-protecting-your-business-against-ai-enabled-attacks-like-artex/).
