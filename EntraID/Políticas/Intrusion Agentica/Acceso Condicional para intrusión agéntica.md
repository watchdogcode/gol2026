# Acceso Condicional para intrusión agéntica — Proyecto GOL

## Introducción

Esta guía reúne las **14 políticas de Acceso Condicional** recomendadas en la [guía de contención y recuperación de Microsoft DART](https://techcommunity.microsoft.com/blog/microsoft-defender-experts/containment-and-recovery-operation-guidance-in-the-fight-against-agentic-intrusi/4582026#community-4582026-toc-hId--876280001). Su propósito es ayudar al equipo de respuesta a seleccionar, configurar y verificar los controles aplicables durante una intrusión agéntica en Microsoft Entra ID. Complementa el [playbook IR de GOL](../../../IR/Playbooks/Playbook%20IR%20-%20Intrusion%20Agentica.md) y la [línea base de Acceso Condicional](../Linea%20base%20Conditional%20Access%20Policies.md); no contiene políticas desplegadas ni plantillas de importación.

Las CAP 01–09 cubren controles para usuarios, administradores y el registro de información de seguridad. Las CAP W01 y W02 se aplican a identidades de carga de trabajo. Las CAP A–C son medidas de emergencia con un impacto operativo amplio. Antes de activar cualquier política, verificar su alcance y sus dependencias, confirmar el acceso de emergencia y obtener las autorizaciones correspondientes.

## Índice

- [Despliegue y verificación](#despliegue-y-verificación)
- [Alcance de las identidades de carga](#alcance-de-las-identidades-de-carga)
- [Políticas para usuarios y administradores](#políticas-para-usuarios-y-administradores)
- [Políticas para identidades de carga](#políticas-para-identidades-de-carga)
- [Políticas de emergencia](#políticas-de-emergencia)

| Política | Uso |
|---|---|
| [CAP 01 — MFA para todos](#cap-01) | Línea base de usuarios. |
| [CAP 02 — MFA resistente al phishing para administradores](#cap-02) | Protección de roles administrativos. |
| [CAP 03 — Restringir acceso por ubicación corporativa](#cap-03) | Contención por red corporativa aprobada. |
| [CAP 04 — Bloquear autenticación heredada](#cap-04) | Bloqueo de clientes heredados. |
| [CAP 05 — MFA por riesgo de inicio de sesión](#cap-05) | Exigir MFA ante riesgo medio o alto del inicio. |
| [CAP 06 — Bloquear usuarios de riesgo alto](#cap-06) | Bloqueo durante la contención activa; transición a remediación en recuperación. |
| [CAP 07 — Bloquear Device Code Flow](#cap-07) | Bloqueo del flujo con excepciones operativas verificadas. |
| [CAP 08 — Bloquear utilidades de Microsoft Graph](#cap-08) | Restricción de recursos específicos según la figura 2; incluye Azure Resource Manager. |
| [CAP 09 — Restringir registro de información de seguridad](#cap-09) | Limitar el registro a ubicaciones aprobadas. |
| [CAP W01 — Bloquear cargas desde redes maliciosas](#cap-w01) | Plano de aplicaciones: `Block Malicious Workload Identity Network Access`. |
| [CAP W02 — Bloquear cargas de riesgo alto](#cap-w02) | Plano de aplicaciones: `Block Risky Workload Identities`. |
| [CAP A — Bloquear aplicaciones Microsoft 365](#cap-a) | Emergencia APT: conservar solo excepciones aprobadas. |
| [CAP B — Bloquear aplicaciones fuera del ámbito de A](#cap-b) | Emergencia APT: complemento de CAP A. |
| [CAP C — Bloquear identidades de carga](#cap-c) | Emergencia APT: interrupción amplia de los service principals elegibles. |

## Despliegue y verificación

**Ruta en el portal:** Entra ID → Conditional Access → Policies → New policy.

**Reversión:** restaurar la configuración anterior aprobada desde una cuenta administrativa cuyo acceso se haya verificado. Comprobar la recuperación del servicio y conservar los controles equivalentes de la línea base. Durante un incidente, registrar en el caso la autorización del comandante del incidente (IC) y la evidencia de la reversión.

1. **Preparar:** inventariar las políticas vigentes, sus dependencias y exclusiones. Si ya existe un control equivalente, comprobarlo en lugar de duplicarlo. Verificar desde un equipo confiable el acceso de dos cuentas de emergencia y confirmar la disponibilidad de un canal de comunicación fuera del inquilino de Microsoft Entra. Comprobar las licencias: Entra ID P1 para Acceso Condicional de usuarios; Entra ID P2 o Entra Suite para las señales de riesgo indicadas; y Workload Identities Premium para crear o modificar políticas aplicables a principales de servicio.
2. **Evaluar:** usar el modo **Solo informe (Report-only)** y revisar los registros de inicio de sesión del grupo piloto. Distinguir el resultado previsto del bloqueo efectivo: este modo no aplica los controles de bloqueo. Incluir cuentas de usuario, administrativas y de emergencia, así como las dependencias críticas. Una exclusión en una política no anula los bloqueos de otra. Si la urgencia impide completar el ciclo ordinario de pruebas, documentar la decisión y las salvaguardas con el comandante del incidente (IC), conforme al Plan CSIRT.
3. **Activar y verificar:** el IC autoriza los cambios de alto impacto. Mantener CAP A, B y C **Desactivadas (Off)** fuera de una emergencia autorizada. Evaluar A y B en conjunto, incluido el acceso administrativo y la disponibilidad de las comunicaciones. Tras la activación, registrar la hora UTC, el identificador de la política, el alcance, las exclusiones, la autorización y el resultado observado. Activar únicamente los controles necesarios para el incidente.
4. **Recuperar:** retirar por fases las restricciones temporales con autorización del IC y supervisar el acceso posterior. Conservar los controles permanentes equivalentes. Para las identidades de carga, correlacionar las solicitudes de tokens con la auditoría del recurso de destino: bloquear nuevas solicitudes no revoca por sí solo los tokens ya emitidos.

### Alcance de las identidades de carga

DART recomienda cubrir todos los **principales de servicio propios** (*service principals*) que admitan estas políticas. Si el portal no ofrece un selector global aplicable, asignarlos directamente y mantener actualizado el inventario. La pertenencia a un grupo no hace que la política se aplique al principal de servicio. Según [Microsoft Learn](https://learn.microsoft.com/entra/identity/conditional-access/workload-identity), estas políticas no cubren identidades administradas, aplicaciones SaaS de Microsoft o de terceros ni aplicaciones multiinquilino. Aplicar a esas identidades los controles del recurso, la aplicación o los permisos, según el playbook. Las ubicaciones con nombre son objetos auxiliares, no políticas adicionales.

## Políticas para usuarios y administradores

### CAP 01

**Exigir MFA para todos los usuarios**

Exige autenticación multifactor (MFA) a los usuarios incluidos. Es un control de línea base para reducir el riesgo asociado al uso de credenciales robadas.

**Uso previsto:** Línea base  
**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP 1.

#### Configuración en Microsoft Entra

| Campo | Valor |
|---|---|
| Nombre sugerido | GOL - CAP 01 - Exigir MFA para todos los usuarios |
| Usuarios o identidades de carga | Todos los usuarios; excluir cuentas de emergencia verificadas. |
| Recursos o acciones de destino | Todos los recursos. |
| Red y condiciones | Sin filtro de riesgo ni ubicación. |
| Control de concesión (**Grant**) | Requerir MFA; en GOL, usar la fuerza integrada **Multifactor authentication** si los métodos habilitados son compatibles. |
| Estado inicial | **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente. |

#### Validación e impacto

- **Validación:** Con una cuenta del grupo piloto cuya sesión aún no satisface MFA, comprobar que se exige un método admitido. Verificar que una cuenta de emergencia excluida conserva el acceso.
- **Impacto y dependencias:** Verificar los escenarios con invitados, los métodos habilitados y el acceso al registro y a la recuperación de credenciales. Si la sesión ya satisface MFA, Entra puede no presentar otra solicitud de autenticación.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-mfa-strength) · [Volver al índice](#índice)

### CAP 02

**Exigir MFA resistente al phishing para administradores**

Exige un método de autenticación multifactor resistente al phishing a los administradores incluidos, para proteger las funciones con mayor impacto sobre el inquilino.

**Uso previsto:** Línea base prioritaria  
**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP 2.

#### Configuración en Microsoft Entra

| Campo | Valor |
|---|---|
| Nombre sugerido | GOL - CAP 02 - Exigir MFA resistente al phishing para administradores |
| Usuarios o identidades de carga | Roles de directorio administrativos aplicables; usar grupos administrados para cubrir perfiles no incluidos en la selección de roles. Excluir cuentas de emergencia. |
| Recursos o acciones de destino | Todos los recursos. |
| Red y condiciones | Sin filtro de riesgo ni ubicación. |
| Control de concesión (**Grant**) | Requerir fuerza de autenticación **Phishing-resistant MFA**. |
| Estado inicial | **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente. |

#### Validación e impacto

- **Validación:** Verificar que un administrador del grupo piloto puede autenticarse mediante FIDO2 u otro método admitido y que los métodos que no cumplen la fuerza de autenticación no satisfacen el control.
- **Impacto y dependencias:** Comprobar la cobertura de las asignaciones elegibles y activas en Privileged Identity Management (PIM), incluidos los roles que no figuran en la plantilla. Registrar y probar los métodos antes de exigirlos.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/policy-admin-phish-resistant-mfa) · [Volver al índice](#índice)

### CAP 03

**Restringir acceso a ubicaciones corporativas**

Limita el acceso a los recursos protegidos a las ubicaciones con nombre corporativas aprobadas. En GOL, se aplica a un ámbito acordado de usuarios y recursos.

**Uso previsto:** Restricción de contención; alcance acordado  
**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP 3.

#### Configuración en Microsoft Entra

| Campo | Valor |
|---|---|
| Nombre sugerido | GOL - CAP 03 - Restringir acceso a ubicaciones corporativas |
| Usuarios o identidades de carga | Usuarios y grupos protegidos aprobados por el IC; excluir cuentas de emergencia verificadas. |
| Recursos o acciones de destino | Recursos definidos para el frente afectado; escalar a todos los recursos solo con aprobación explícita. |
| Red y condiciones | **Network**: incluir cualquier ubicación; excluir únicamente las ubicaciones con nombre corporativas aprobadas. |
| Control de concesión (**Grant**) | Bloquear acceso fuera de las ubicaciones corporativas para el ámbito acordado. |
| Estado inicial | **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente. |

#### Validación e impacto

- **Validación:** Verificar que el bloqueo no se aplica a un inicio de sesión de prueba desde una salida corporativa aprobada y sí se aplica desde una red no autorizada.
- **Impacto y dependencias:** DART no fija grupos ni recursos. Esta ficha propone una lista de redes permitidas como implementación GOL. Verificar las direcciones públicas IPv4 e IPv6 observadas para VPN y servidores proxy, así como el acceso de recuperación. La ubicación de red no acredita por sí sola la identidad.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/policy-block-by-location) · [Volver al índice](#índice)

### CAP 04

**Bloquear autenticación heredada**

Bloquea clientes que usan autenticación heredada. Los clientes que usan autenticación moderna no quedan incluidos por ese filtro.

**Uso previsto:** Línea base  
**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP 4.

#### Configuración en Microsoft Entra

| Campo | Valor |
|---|---|
| Nombre sugerido | GOL - CAP 04 - Bloquear autenticación heredada |
| Usuarios o identidades de carga | Todos los usuarios; excluir las cuentas de emergencia de acuerdo con la línea base GOL, sin habilitarles por ello protocolos heredados. |
| Recursos o acciones de destino | Todos los recursos. |
| Red y condiciones | **Client apps**: seleccionar únicamente **Exchange ActiveSync clients** y **Other clients** (autenticación heredada). |
| Control de concesión (**Grant**) | Bloquear acceso. |
| Estado inicial | **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente. |

#### Validación e impacto

- **Validación:** Una conexión heredada de prueba queda bloqueada; un cliente moderno no coincide con esta política.
- **Impacto y dependencias:** Inventariar equipos, integraciones y protocolos heredados antes de aplicar; no crear excepciones indefinidas. Probar clientes con autenticación moderna durante la aplicación al grupo piloto.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/policy-block-legacy-authentication) · [Volver al índice](#índice)

### CAP 05

**Exigir MFA por riesgo medio o alto del inicio de sesión**

Exige MFA cuando Microsoft Entra ID Protection clasifica el inicio de sesión como de riesgo medio o alto. Evalúa el evento de autenticación, no el riesgo acumulado de la cuenta.

**Uso previsto:** Contención basada en riesgo (Entra ID Protection)  
**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP 5.

#### Configuración en Microsoft Entra

| Campo | Valor |
|---|---|
| Nombre sugerido | GOL - CAP 05 - Exigir MFA por riesgo medio o alto del inicio de sesión |
| Usuarios o identidades de carga | Todos los usuarios; excluir cuentas de emergencia verificadas. |
| Recursos o acciones de destino | Todos los recursos. |
| Red y condiciones | **Sign-in risk**: Medium y High. No configurar User risk en esta política. |
| Control de concesión (**Grant**) | Requerir MFA. No usar esta CAP como sustituto del bloqueo de CAP 06. |
| Estado inicial | **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente. |

#### Validación e impacto

- **Validación:** En un evento de prueba evaluado con riesgo medio/alto, comprobar que la política exige MFA o registra el requisito como ya satisfecho.
- **Impacto y dependencias:** Validar licencia Entra ID P2/Entra Suite y capacidades de usuarios invitados. Si CAP 06 bloquea al usuario, satisfacer MFA en CAP 05 no anula ese bloqueo.

[Referencia de configuración](https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-risk-policies#sign-in-risk-policy-in-conditional-access) · [Volver al índice](#índice)

### CAP 06

**Bloquear usuarios con riesgo alto**

Bloquea a los usuarios clasificados con riesgo alto durante la contención activa. En recuperación, sustituir el bloqueo por el control de remediación aprobado.

**Uso previsto:** Contención activa (Entra ID Protection)  
**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP 6.

#### Configuración en Microsoft Entra

| Campo | Valor |
|---|---|
| Nombre sugerido | GOL - CAP 06 - Bloquear usuarios con riesgo alto |
| Usuarios o identidades de carga | Todos los usuarios; excluir cuentas de emergencia verificadas y monitorizar su uso. |
| Recursos o acciones de destino | Todos los recursos. |
| Red y condiciones | **User risk**: High. No sustituir por Sign-in risk. |
| Control de concesión (**Grant**) | Bloquear acceso durante el ataque. DART recomienda bloquear el acceso en este escenario, en lugar de exigir una fuerza de autenticación. |
| Estado inicial | **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente. |

#### Validación e impacto

- **Validación:** Un usuario piloto evaluado con User risk alto queda bloqueado; un evento de Sign-in risk alto por sí solo no satisface esta condición.
- **Impacto y dependencias:** Validar Entra ID P2/Entra Suite. Tras recuperar el control, DART indica pasar del bloqueo a cambio seguro de contraseña. Restaurar la remediación aprobada de GOL: comprobar el registro de métodos MFA, el autoservicio de restablecimiento de contraseña (SSPR) y, si corresponde, la escritura diferida de contraseñas en entornos híbridos. Para usuarios sin contraseña, consultar en Microsoft Learn el control vigente de remediación del riesgo.

[Referencia de configuración](https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-risk-policies#user-risk-policy-in-conditional-access) · [Volver al índice](#índice)

### CAP 07

**Bloquear Device Code Flow**

Bloquea el flujo de código de dispositivo. Mantiene únicamente las excepciones aprobadas para identidades cuya dependencia de ese flujo esté verificada.

**Uso previsto:** Restricción de contención  
**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP 7.

#### Configuración en Microsoft Entra

| Campo | Valor |
|---|---|
| Nombre sugerido | GOL - CAP 07 - Bloquear Device Code Flow |
| Usuarios o identidades de carga | Todos los usuarios. Excluir cuentas de emergencia y las identidades identificadas y autorizadas que dependan del flujo de código de dispositivo, como las cuentas de recurso de Salas de Microsoft Teams cuya dependencia se haya comprobado. |
| Recursos o acciones de destino | Todos los recursos. |
| Red y condiciones | **Authentication flows**: **Device code flow**. No seleccionar **Authentication transfer** para esta ficha. |
| Control de concesión (**Grant**) | Bloquear acceso. |
| Estado inicial | **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente. |

#### Validación e impacto

- **Validación:** Comprobar el bloqueo con una cuenta piloto no excluida. Verificar también una sala autorizada y un inicio de sesión mediante un flujo de autenticación moderno distinto.
- **Impacto y dependencias:** Registrar propietario, justificación y caducidad de excepciones. Usar otra autenticación aprobada en herramientas administrativas y scripts cuando sea viable.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/policy-block-authentication-flows) · [Volver al índice](#índice)

### CAP 08

**Bloquear utilidades de Microsoft Graph**

Restringe el acceso a los tres recursos de la figura 2 de DART, incluido Azure Resource Manager. No constituye un bloqueo general de Microsoft Graph ni sustituye los controles sobre identidades de carga.

**Uso previsto:** Contención de alto impacto; validar la Figura 2 de DART  
**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP 8.

#### Configuración en Microsoft Entra

| Campo | Valor |
|---|---|
| Nombre sugerido | GOL - CAP 08 - Bloquear utilidades de Microsoft Graph |
| Usuarios o identidades de carga | Todos los usuarios en la figura. En GOL, exceptuar las cuentas de emergencia verificadas y no autorizar exclusiones adicionales sin revisión del IC. |
| Recursos o acciones de destino | Seleccionar exactamente los tres recursos de la tabla inferior, verificando su `appId` en el tenant y la evaluación efectiva. |
| Red y condiciones | Sin condición adicional en la figura. |
| Control de concesión (**Grant**) | Bloquear acceso. |
| Estado inicial | **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente. |

#### Recursos de la figura 2

| Recurso | Application (client) ID |
|---|---|
| Azure Resource Manager | `797f4846-ba00-4fd7-ba43-dac1f8f63013` |
| Graph Explorer | `de8bc8b5-d9f9-48b1-a8ad-b748da725064` |
| Microsoft Graph Command Line Tools | `14d82eec-204b-4c2f-b7e8-296a70dab67e` |

La figura muestra truncado el ID de Graph Explorer. Verificar su valor completo en los registros de inicio de sesión y en la aplicación del tenant. Usar el Application (client) ID, no el Object ID del service principal ni el ID del recurso Microsoft Graph.

#### Validación e impacto

- **Validación:** Probar Graph Explorer, herramientas de línea de comandos de Graph y operaciones de Azure Resource Manager con un piloto no exceptuado. Validar además el acceso administrativo de emergencia.
- **Impacto y dependencias:** La política **no** equivale a bloquear toda la API de Microsoft Graph ni se aplica a solicitudes autenticadas únicamente con credenciales de aplicación (*app-only*). Incluir Azure Resource Manager puede interrumpir administración legítima de Azure. Si un recurso no está disponible en el selector o los registros no confirman que se aplique la política, escalar al IC. No sustituirlo por el recurso Microsoft Graph ni ampliar el ámbito a todos los recursos.

[Referencia de configuración](https://techcommunity.microsoft.com/t5/s/gxcuf89792/images/bS00NTgyMDI2LXVjN2tlaw?image-dimensions=771x952&revision=17) · [Volver al índice](#índice)

### CAP 09

**Restringir el registro de información de seguridad**

Restringe el registro de información de seguridad a ubicaciones de red aprobadas. El destino de la política es la acción de registro, no el acceso general a las aplicaciones.

**Uso previsto:** Restricción de contención  
**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP 9.

#### Configuración en Microsoft Entra

| Campo | Valor |
|---|---|
| Nombre sugerido | GOL - CAP 09 - Restringir el registro de información de seguridad |
| Usuarios o identidades de carga | Todos los usuarios en el ámbito del incidente; proteger cuentas de emergencia y validar el alta de usuarios nuevos e invitados. |
| Recursos o acciones de destino | **User actions** → **Register security information**; no seleccionar todos los recursos. |
| Red y condiciones | **Network**: incluir cualquier ubicación; excluir las ubicaciones con nombre aprobadas para registro. |
| Control de concesión (**Grant**) | Bloquear el registro desde fuera de esas ubicaciones para implementar la restricción de DART. La variante de Microsoft Learn que exige MFA fuera de la red autorizada no aplica este bloqueo. |
| Estado inicial | **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente. |

#### Validación e impacto

- **Validación:** Comprobar que el registro de información de seguridad se bloquea fuera de las ubicaciones aprobadas y que, dentro de ellas, siguen aplicándose los demás controles.
- **Impacto y dependencias:** Validar registro combinado, SSPR, Windows Hello for Business y macOS Platform SSO si aplican. Un pase de acceso temporal (Temporary Access Pass) no anula un bloqueo basado en la ubicación de red.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-security-info-registration) · [Volver al índice](#índice)

## Políticas para identidades de carga

### CAP W01

**Bloquear identidades de carga desde redes maliciosas**

Bloquea nuevas solicitudes de token de los principales de servicio incluidos cuando proceden de ubicaciones con nombre que contienen direcciones IP o rangos confirmados como maliciosos.

**Uso previsto:** Contención del plano de aplicaciones  
**Referencia en DART:** App Plane Containment — `Block Malicious Workload Identity Network Access` (W01 es el identificador GOL).

#### Configuración en Microsoft Entra

| Campo | Valor |
|---|---|
| Nombre sugerido | GOL - CAP W01 - Bloquear identidades de carga desde redes maliciosas |
| Usuarios o identidades de carga | Identidades de carga → todos los service principals propios elegibles. Verificar cobertura real según el índice. |
| Recursos o acciones de destino | Todos los recursos. |
| Red y condiciones | **Network**: incluir únicamente las ubicaciones con nombre que contengan direcciones IP o rangos confirmados como maliciosos; no usar **Any location** ni una ubicación corporativa como condición de bloqueo. |
| Control de concesión (**Grant**) | Bloquear acceso. |
| Estado inicial | **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente. |

#### Validación e impacto

- **Validación:** Comprobar en **Service principal sign-ins** que la política se aplica a las nuevas solicitudes de token procedentes de los rangos incluidos. Utilizar una ubicación de prueba aprobada y confirmar que la política no afecta a las redes operativas autorizadas.
- **Impacto y dependencias:** Verificar la vigencia de cada indicador y evaluar si las direcciones pertenecen a rangos compartidos. Actualizar la ubicación con nombre cuando cambie la evidencia. Este control no sustituye la rotación de credenciales ni las restricciones en los recursos de destino.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/workload-identity) · [Volver al índice](#índice)

### CAP W02

**Bloquear identidades de carga de riesgo alto**

Bloquea nuevas solicitudes de token de los principales de servicio incluidos que se clasifican con riesgo alto. Es un control independiente del riesgo del usuario y del riesgo de inicio de sesión.

**Uso previsto:** Contención del plano de aplicaciones  
**Referencia en DART:** App Plane Containment — `Block Risky Workload Identities` (W02 es el identificador GOL).

#### Configuración en Microsoft Entra

| Campo | Valor |
|---|---|
| Nombre sugerido | GOL - CAP W02 - Bloquear identidades de carga de riesgo alto |
| Usuarios o identidades de carga | Identidades de carga → todos los service principals propios elegibles. Verificar cobertura real según el índice. |
| Recursos o acciones de destino | Todos los recursos. |
| Red y condiciones | **Service principal risk**: High. No seleccionar User risk ni Sign-in risk. |
| Control de concesión (**Grant**) | Bloquear acceso. |
| Estado inicial | **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente. |

#### Validación e impacto

- **Validación:** Revisar el motivo del riesgo y el resultado de Acceso Condicional en **Service principal sign-ins**. Si no se dispone de un evento de prueba con riesgo alto, registrar la validación como pendiente.
- **Impacto y dependencias:** Confirmar la licencia Workload Identities Premium y la disponibilidad de las señales de riesgo. Antes de restablecer el acceso, investigar el incidente, eliminar la persistencia identificada y remediar el riesgo. No reducir el umbral para eludir el proceso de remediación.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/workload-identity) · [Volver al índice](#índice)

## Políticas de emergencia

### CAP A

**Bloquear acceso a Microsoft 365**

Restringe de forma temporal el acceso al conjunto aprobado de recursos de Microsoft 365. Coordinar su alcance y sus excepciones con CAP B antes de activar ambas.

**Uso previsto:** Emergencia APT; mantener desactivada fuera de un incidente autorizado  
**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP A.

#### Configuración en Microsoft Entra

| Campo | Valor |
|---|---|
| Nombre sugerido | GOL - CAP A - Bloquear acceso a Microsoft 365 |
| Usuarios o identidades de carga | Todos los usuarios; excluir administradores, cuentas de emergencia y el grupo mínimo de personal clave aprobado por el IC. |
| Recursos o acciones de destino | Microsoft 365: conjunto exacto de recursos acordado con CAP B. Validar componentes y dependencias de Exchange/Teams; si se selecciona la suite, la exclusión del usuario afecta a toda la suite para esta política. |
| Red y condiciones | Ninguna condición adicional. |
| Control de concesión (**Grant**) | Bloquear acceso. |
| Estado inicial | **Desactivada (Off)** fuera de una emergencia autorizada; usar **Solo informe (Report-only)** para evaluar el alcance antes de activarla. |

#### Validación e impacto

- **Validación:** Comprobar que CAP A bloquea a un usuario ordinario y no se aplica al personal clave ni a las cuentas de emergencia excluidas. Probar CAP A y CAP B juntas en el grupo piloto y comprobar la disponibilidad de los canales aprobados.
- **Impacto y dependencias:** Una excepción en A no anula otros bloqueos ni otorga acceso. Si la suite se selecciona como un solo recurso, no presentar la exclusión como limitada a Teams y Exchange. Usar un canal fuera de banda cuando no se pueda garantizar la comunicación.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps) · [Volver al índice](#índice)

### CAP B

**Bloquear el acceso fuera del conjunto de Microsoft 365 de CAP A**

Bloquea el acceso a los recursos que quedan fuera del conjunto de Microsoft 365 definido en CAP A. Es una medida complementaria y debe evaluarse con CAP A.

**Uso previsto:** Emergencia APT; mantener desactivada fuera de un incidente autorizado  
**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP B.

#### Configuración en Microsoft Entra

| Campo | Valor |
|---|---|
| Nombre sugerido | GOL - CAP B - Bloquear el acceso fuera del conjunto de Microsoft 365 de CAP A |
| Usuarios o identidades de carga | Todos los usuarios; excluir administradores y cuentas de emergencia. Cualquier otra excepción de personal crítico requiere aprobación expresa del IC. |
| Recursos o acciones de destino | Todos los recursos **excepto exactamente** el conjunto de Microsoft 365 seleccionado en CAP A. |
| Red y condiciones | Ninguna condición adicional. |
| Control de concesión (**Grant**) | Bloquear acceso. |
| Estado inicial | **Desactivada (Off)** fuera de una emergencia autorizada; usar **Solo informe (Report-only)** para evaluar el alcance antes de activarla. |

#### Validación e impacto

- **Validación:** Comprobar que se bloquea a un usuario ordinario en los recursos fuera del ámbito de CAP A. Verificar el resultado de CAP A para Microsoft 365, el acceso de un miembro del personal clave sin rol administrativo y el acceso administrativo de recuperación.
- **Impacto y dependencias:** No activar como sustituto de CAP A. Probar ambas políticas y sus dependencias en conjunto. Si un canal crítico depende de un recurso bloqueado por B, resolverlo antes de activar y mantener canal alterno.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps) · [Volver al índice](#índice)

### CAP C

**Bloquear identidades de carga**

Bloquea de forma amplia las nuevas solicitudes de token de los principales de servicio incluidos. Puede interrumpir servicios críticos y no revoca por sí sola los tokens ya emitidos.

**Uso previsto:** Emergencia APT; mantener desactivada fuera de un incidente autorizado  
**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP C.

#### Configuración en Microsoft Entra

| Campo | Valor |
|---|---|
| Nombre sugerido | GOL - CAP C - Bloquear identidades de carga |
| Usuarios o identidades de carga | Seleccionar todos los principales de servicio propios que admitan la política. Verificar la cobertura según las instrucciones del catálogo. |
| Recursos o acciones de destino | Todos los recursos. |
| Red y condiciones | Ninguna condición adicional. |
| Control de concesión (**Grant**) | Bloquear acceso. |
| Estado inicial | **Desactivada (Off)** fuera de una emergencia autorizada; usar **Solo informe (Report-only)** para evaluar el alcance antes de activarla. |

#### Validación e impacto

- **Validación:** Comprobar que se bloquea una nueva solicitud de token de un principal de servicio del grupo piloto. Verificar por separado en los recursos el uso de tokens emitidos previamente.
- **Impacto y dependencias:** Puede interrumpir canalizaciones de despliegue y servicios críticos. El bloqueo no sustituye el aislamiento de recursos ni los controles sobre tokens ya emitidos o identidades fuera del ámbito. Acordar con el responsable del servicio cómo gestionar las dependencias y en qué orden restablecerlas.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/workload-identity) · [Volver al índice](#índice)
