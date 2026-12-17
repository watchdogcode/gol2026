# Acceso Condicional para intrusión agéntica — Proyecto GOL

Esta guía reúne las **14 políticas de Acceso Condicional** recomendadas en la
[guía de contención y recuperación de Microsoft DART](https://techcommunity.microsoft.com/blog/microsoft-defender-experts/containment-and-recovery-operation-guidance-in-the-fight-against-agentic-intrusi/4582026#community-4582026-toc-hId--876280001).
Establece criterios para que el equipo de respuesta seleccione, configure y
verifique los controles aplicables ante una intrusión agéntica en Microsoft
Entra ID.

Complementa el
[playbook de respuesta a incidentes de GOL](../../../IR/Playbooks/Playbook%20IR%20-%20Intrusion%20Agentica.md)
y la
[línea base de Acceso Condicional](../Politica%20de%20Acceso%20Condicional.md).
**Su contenido es una guía de configuración; no acredita el despliegue de las
políticas ni incluye plantillas de importación.**

## Prerrequisitos

- Tener dos cuentas **break-glass** verificadas desde un equipo confiable y
  excluidas de las políticas para usuarios según el alcance aprobado.
- Iniciar las políticas de línea base y contención para usuarios e identidades
  de carga de trabajo, excepto la de registro de información de seguridad en
  **Report-only**. Mantener las tres políticas de emergencia en **Off** fuera de
  una emergencia autorizada; evaluarlas en **Report-only** antes de activarlas.
  Mantener la política de registro de información de seguridad en **Off** hasta
  una prueba piloto autorizada: el ámbito **User actions** no admite
  **Report-only**.
- Verificar licencias: **Microsoft Entra ID P1** para usuarios; **Microsoft
  Entra ID P2 o Microsoft Entra Suite** para las señales de riesgo
  correspondientes; **Microsoft Entra Workload ID Premium** para principales de
  servicio.
- Inventariar controles equivalentes, exclusiones y dependencias para evitar
  duplicados.
- Confirmar un canal de comunicación independiente del inquilino y obtener las
  autorizaciones correspondientes antes de activar bloqueos.

En esta guía, **identidades de carga de trabajo (workload identities)** designa
las identidades de aplicaciones y servicios; **Microsoft Entra Workload ID
Premium** es el nombre de la licencia, no una traducción del tipo de identidad.
**Intensidad de autenticación (authentication strength)** es el nombre del
control. Los nombres de campos, controles y estados del portal se conservan en
inglés, como en la
[línea base de Acceso Condicional](../Politica%20de%20Acceso%20Condicional.md).
Las políticas de MFA para todos los usuarios, MFA resistente al phishing para
administradores, bloqueo de autenticación heredada y MFA por riesgo de inicio de
sesión parten de las plantillas del documento base; las demás se configuran
mediante **New policy**.

Referencias de terminología:
[identidades de carga de trabajo](https://learn.microsoft.com/es-es/entra/identity/conditional-access/workload-identity),
[Microsoft Entra Workload ID Premium](https://learn.microsoft.com/es-es/entra/workload-id/workload-identities-faqs)
e
[intensidad de autenticación](https://learn.microsoft.com/es-es/entra/identity/authentication/concept-authentication-strengths).

## Índice

- [Despliegue y verificación](#despliegue-y-verificación)
- [Alcance de las identidades de carga de trabajo](#alcance-de-las-identidades-de-carga-de-trabajo)
- [Orden recomendado de despliegue](#orden-recomendado-de-despliegue)

| Política                                                                                                                                                                            | Finalidad operativa                                                                                                      |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| [Exigir MFA para todos los usuarios](#exigir-mfa-para-todos-los-usuarios)                                                                                                           | Línea base de autenticación de usuarios.                                                                                 |
| [Exigir MFA resistente al phishing para administradores](#exigir-mfa-resistente-al-phishing-para-administradores)                                                                   | Protección de roles administrativos.                                                                                     |
| [Restringir acceso a ubicaciones corporativas](#restringir-acceso-a-ubicaciones-corporativas)                                                                                       | Contención mediante ubicaciones de red corporativas aprobadas.                                                           |
| [Bloquear autenticación heredada](#bloquear-autenticación-heredada)                                                                                                                 | Bloqueo de clientes heredados.                                                                                           |
| [Exigir MFA por riesgo medio o alto del inicio de sesión](#exigir-mfa-por-riesgo-medio-o-alto-del-inicio-de-sesión)                                                                 | Autenticación multifactor ante riesgo medio o alto del inicio de sesión.                                                 |
| [Bloquear usuarios con riesgo alto](#bloquear-usuarios-con-riesgo-alto)                                                                                                             | Bloqueo durante la contención activa y transición a la remediación durante la recuperación.                              |
| [Bloquear el flujo de código de dispositivo](#bloquear-el-flujo-de-código-de-dispositivo)                                                                                           | Bloqueo del flujo de código de dispositivo, con excepciones operativas verificadas.                                      |
| [Bloquear el acceso a herramientas de Microsoft Graph y Azure Resource Manager](#bloquear-el-acceso-a-herramientas-de-microsoft-graph-y-azure-resource-manager)                     | Restricción de los recursos especificados en la figura 2 de DART, incluido Azure Resource Manager.                       |
| [Restringir el registro de información de seguridad](#restringir-el-registro-de-información-de-seguridad)                                                                           | Registro limitado a ubicaciones aprobadas.                                                                               |
| [Bloquear identidades de carga de trabajo desde redes maliciosas](#bloquear-identidades-de-carga-de-trabajo-desde-redes-maliciosas)                                                 | Contención del plano de aplicaciones: `Block Malicious Workload Identity Network Access`.                                |
| [Bloquear identidades de carga de trabajo de riesgo alto](#bloquear-identidades-de-carga-de-trabajo-de-riesgo-alto)                                                                 | Contención del plano de aplicaciones: `Block Risky Workload Identities`.                                                 |
| [Bloquear el acceso a Microsoft 365](#bloquear-el-acceso-a-microsoft-365)                                                                                                           | Emergencia ante una amenaza persistente avanzada (APT): conservar únicamente las excepciones aprobadas.                  |
| [Bloquear el acceso a recursos no incluidos en el grupo de aplicaciones de Microsoft 365](#bloquear-el-acceso-a-recursos-no-incluidos-en-el-grupo-de-aplicaciones-de-microsoft-365) | Emergencia APT: restricción complementaria de [Bloquear el acceso a Microsoft 365](#bloquear-el-acceso-a-microsoft-365). |
| [Bloquear identidades de carga de trabajo](#bloquear-identidades-de-carga-de-trabajo)                                                                                               | Emergencia APT: bloqueo amplio de nuevas solicitudes de token de los principales de servicio compatibles.                |

---

## Exigir MFA para todos los usuarios

### Objetivo

Exige autenticación multifactor (MFA) a los usuarios incluidos. Es un control de
línea base para reducir el riesgo asociado al uso de credenciales robadas.

**Uso previsto:** Control de línea base.

**Referencia en DART:** Cloud Identity and Infrastructure Containment.

### Pasos

1. Ir a <https://entra.microsoft.com>
2. Entra ID → Protection → Conditional Access
3. **Create new policy from template**
4. Categoría: **Secure foundation**
5. Template: **Require multifactor authentication for all users**
6. Revisar y ajustar el nombre, las asignaciones, las exclusiones y los
   controles según la sección **Configuración**; mantener **Report-only**.
7. Review + Create

### Configuración

- Name: Exigir MFA para todos los usuarios
- Users: Todos los usuarios; excluir cuentas de emergencia verificadas.
- Target resources: Todos los recursos.
- Conditions: Sin filtro de riesgo ni ubicación.
- Grant: Requerir MFA; en GOL, usar la intensidad de autenticación integrada
  **Multifactor authentication** si los métodos habilitados son compatibles.
- Enable policy: **Solo informe (Report-only)** para evaluar el alcance y el
  impacto; pasar a **Activada (On)** únicamente tras la aprobación
  correspondiente.

### Validación e impacto

- **Validación:** Comprobar, con una cuenta del grupo piloto cuya sesión aún no
  satisfaga el requisito de MFA, que se exige un método admitido. Verificar que
  una cuenta de emergencia excluida conserva el acceso.
- **Impacto y dependencias:** Verificar los escenarios con invitados, los
  métodos habilitados y el acceso al registro y a la recuperación de
  credenciales. Si la sesión ya satisface MFA, Entra puede no presentar otra
  solicitud de autenticación.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-mfa-strength)
· [Volver al índice](#índice)

---

## Exigir MFA resistente al phishing para administradores

### Objetivo

Exige un método de autenticación multifactor resistente al phishing a los
administradores incluidos, para proteger las funciones con mayor impacto sobre
el inquilino.

**Uso previsto:** Control prioritario de línea base.

**Referencia en DART:** Cloud Identity and Infrastructure Containment.

### Pasos

1. Ir a <https://entra.microsoft.com>
2. Entra ID → Protection → Conditional Access
3. **Create new policy from template**
4. Categoría: **Protect administrators**
5. Template: **Require phishing-resistant multifactor authentication for
   administrators**
6. Revisar y ajustar el nombre, las asignaciones, las exclusiones y los
   controles según la sección **Configuración**; mantener **Report-only**.
7. Review + Create

### Configuración

- Name: Exigir MFA resistente al phishing para administradores
- Users: Roles de directorio administrativos aplicables; usar grupos
  administrados para cubrir perfiles no incluidos en la selección de roles.
  Excluir cuentas de emergencia.
- Target resources: Todos los recursos.
- Conditions: Sin filtro de riesgo ni ubicación.
- Grant: Requerir intensidad de autenticación **Phishing-resistant MFA**.
- Enable policy: **Solo informe (Report-only)** para evaluar el alcance y el
  impacto; pasar a **Activada (On)** únicamente tras la aprobación
  correspondiente.

### Validación e impacto

- **Validación:** Verificar que un administrador del grupo piloto puede
  autenticarse mediante FIDO2 u otro método admitido y que los métodos que no
  cumplen la intensidad de autenticación no satisfacen el control.
- **Impacto y dependencias:** Comprobar la cobertura de las asignaciones
  elegibles y activas en Microsoft Entra Privileged Identity Management (PIM),
  incluidos los roles que no figuran en la plantilla. Registrar y probar los
  métodos antes de exigirlos.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/policy-admin-phish-resistant-mfa)
· [Volver al índice](#índice)

---

## Restringir acceso a ubicaciones corporativas

### Objetivo

Limita el acceso a los recursos protegidos a las ubicaciones con nombre
corporativas aprobadas. En GOL, su aplicación se circunscribe al conjunto de
usuarios y recursos previamente acordado.

**Uso previsto:** Restricción de contención con alcance previamente acordado.

**Referencia en DART:** Cloud Identity and Infrastructure Containment.

### Pasos

1. Ir a <https://entra.microsoft.com>
2. Entra ID → Protection → Conditional Access → Policies
3. **New policy**
4. Name: **Restringir acceso a ubicaciones corporativas**
5. Users: configurar **Include** y **Exclude** según la sección
   **Configuración**, verificando las cuentas break-glass.
6. Target resources: seleccionar los recursos indicados en **Configuración**.
7. Conditions → **Network**: incluir **Any location** y excluir las ubicaciones
   corporativas aprobadas.
8. Grant → **Block access** → **Select**
9. Enable policy: **Report-only**
10. Revisar las asignaciones y exclusiones → **Create**. No seleccionar **On**
    antes de completar la validación y obtener la autorización correspondiente.

### Configuración

- Name: Restringir acceso a ubicaciones corporativas
- Users: Usuarios y grupos protegidos aprobados por el IC; excluir cuentas de
  emergencia verificadas.
- Target resources: Recursos definidos para el ámbito afectado; ampliar a todos
  los recursos únicamente con aprobación explícita.
- Conditions: **Network**: incluir cualquier ubicación; excluir únicamente las
  ubicaciones con nombre corporativas aprobadas.
- Grant: Bloquear acceso fuera de las ubicaciones corporativas para el ámbito
  acordado.
- Enable policy: **Solo informe (Report-only)** para evaluar el alcance y el
  impacto; pasar a **Activada (On)** únicamente tras la aprobación
  correspondiente.

### Validación e impacto

- **Validación:** Verificar que el bloqueo no se aplica a un inicio de sesión de
  prueba desde una salida corporativa aprobada y sí se aplica desde una red no
  autorizada.
- **Impacto y dependencias:** DART no especifica grupos ni recursos. Esta ficha
  propone una lista de redes permitidas como implementación de GOL. Verificar
  las direcciones públicas IPv4 e IPv6 observadas para VPN y servidores proxy,
  así como el acceso de recuperación. La ubicación de red no acredita, por sí
  sola, la identidad.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/policy-block-by-location)
· [Volver al índice](#índice)

---

## Bloquear autenticación heredada

### Objetivo

Bloquea los clientes que utilizan autenticación heredada. Este filtro no incluye
a los clientes que utilizan autenticación moderna.

**Uso previsto:** Control de línea base.

**Referencia en DART:** Cloud Identity and Infrastructure Containment.

### Pasos

1. Ir a <https://entra.microsoft.com>
2. Entra ID → Protection → Conditional Access
3. **Create new policy from template**
4. Categoría: **Secure foundation**
5. Template: **Block legacy authentication**
6. Revisar y ajustar el nombre, las asignaciones, las exclusiones y los
   controles según la sección **Configuración**; mantener **Report-only**.
7. Review + Create

### Configuración

- Name: Bloquear autenticación heredada
- Users: Todos los usuarios; excluir las cuentas de emergencia de acuerdo con la
  línea base GOL, sin habilitarles por ello protocolos heredados.
- Target resources: Todos los recursos.
- Conditions: **Client apps**: seleccionar únicamente **Exchange ActiveSync
  clients** y **Other clients** (autenticación heredada).
- Grant: Bloquear acceso.
- Enable policy: **Solo informe (Report-only)** para evaluar el alcance y el
  impacto; pasar a **Activada (On)** únicamente tras la aprobación
  correspondiente.

### Validación e impacto

- **Validación:** Comprobar que una conexión de prueba con autenticación
  heredada queda bloqueada y que una conexión con autenticación moderna no
  cumple el filtro de esta política.
- **Impacto y dependencias:** Inventariar los equipos, las integraciones y los
  protocolos heredados antes de activar la política; no establecer excepciones
  indefinidas. Probar los clientes con autenticación moderna durante la
  evaluación del grupo piloto.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/policy-block-legacy-authentication)
· [Volver al índice](#índice)

---

## Exigir MFA por riesgo medio o alto del inicio de sesión

### Objetivo

Exige MFA cuando Microsoft Entra ID Protection clasifica el inicio de sesión
como de riesgo medio o alto. Evalúa el evento de autenticación, no el riesgo
acumulado de la cuenta.

**Uso previsto:** Contención basada en el riesgo del inicio de sesión (Entra ID
Protection).

**Referencia en DART:** Cloud Identity and Infrastructure Containment.

### Pasos

1. Ir a <https://entra.microsoft.com>
2. Entra ID → Protection → Conditional Access
3. **Create new policy from template**
4. Categoría: **Emerging threats**
5. Template: **Require multifactor authentication for risky sign-ins**
6. Revisar y ajustar el nombre, las asignaciones, las exclusiones y los
   controles según la sección **Configuración**; mantener **Report-only**.
7. Review + Create

### Configuración

- Name: Exigir MFA por riesgo medio o alto del inicio de sesión
- Users: Todos los usuarios; excluir cuentas de emergencia verificadas.
- Target resources: Todos los recursos.
- Conditions: **Sign-in risk**: **Medium** y **High**. No configurar **User
  risk** en esta política.
- Grant: Requerir MFA. No usar esta política como sustituto del bloqueo de
  [Bloquear usuarios con riesgo alto](#bloquear-usuarios-con-riesgo-alto).
- Enable policy: **Solo informe (Report-only)** para evaluar el alcance y el
  impacto; pasar a **Activada (On)** únicamente tras la aprobación
  correspondiente.

### Validación e impacto

- **Validación:** Comprobar, en un evento de prueba clasificado con riesgo medio
  o alto, que la política exige MFA o registra el requisito como satisfecho.
- **Impacto y dependencias:** Verificar la disponibilidad de Microsoft Entra ID
  P2 o Microsoft Entra Suite y las capacidades aplicables a usuarios invitados.
  Si [Bloquear usuarios con riesgo alto](#bloquear-usuarios-con-riesgo-alto)
  bloquea al usuario, el cumplimiento de MFA en
  [Exigir MFA por riesgo medio o alto del inicio de sesión](#exigir-mfa-por-riesgo-medio-o-alto-del-inicio-de-sesión)
  no anula ese bloqueo.

[Referencia de configuración](https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-risk-policies#sign-in-risk-policy-in-conditional-access)
· [Volver al índice](#índice)

---

## Bloquear usuarios con riesgo alto

### Objetivo

Bloquea a los usuarios clasificados con riesgo alto durante la contención
activa. Durante la recuperación, sustituir el bloqueo por el control de
remediación aprobado.

**Uso previsto:** Contención activa basada en el riesgo del usuario (Entra ID
Protection).

**Referencia en DART:** Cloud Identity and Infrastructure Containment.

### Pasos

1. Ir a <https://entra.microsoft.com>
2. Entra ID → Protection → Conditional Access → Policies
3. **New policy**
4. Name: **Bloquear usuarios con riesgo alto**
5. Users: configurar **Include** y **Exclude** según la sección
   **Configuración**, verificando las cuentas break-glass.
6. Target resources: seleccionar los recursos indicados en **Configuración**.
7. Conditions → **User risk**: seleccionar **High**; no configurar **Sign-in
   risk**.
8. Grant → **Block access** → **Select**
9. Enable policy: **Report-only**
10. Revisar las asignaciones y exclusiones → **Create**. No seleccionar **On**
    antes de completar la validación y obtener la autorización correspondiente.

### Configuración

- Name: Bloquear usuarios con riesgo alto
- Users: Todos los usuarios; excluir cuentas de emergencia verificadas y
  monitorizar su uso.
- Target resources: Todos los recursos.
- Conditions: **User risk**: **High**. No sustituir por **Sign-in risk**.
- Grant: Bloquear acceso durante el ataque. DART recomienda bloquear el acceso
  en este escenario, en lugar de exigir una intensidad de autenticación.
- Enable policy: **Solo informe (Report-only)** para evaluar el alcance y el
  impacto; pasar a **Activada (On)** únicamente tras la aprobación
  correspondiente.

### Validación e impacto

- **Validación:** Comprobar que un usuario del grupo piloto clasificado con
  **User risk** alto queda bloqueado. Un evento con **Sign-in risk** alto no
  satisface, por sí solo, esta condición.
- **Impacto y dependencias:** Verificar la disponibilidad de Microsoft Entra ID
  P2 o Microsoft Entra Suite. Tras recuperar el control, DART indica sustituir
  el bloqueo por un cambio seguro de contraseña. Restablecer el control de
  remediación aprobado por GOL: comprobar el registro de métodos MFA, el
  autoservicio de restablecimiento de contraseña (SSPR) y, cuando corresponda,
  la escritura diferida de contraseñas (password writeback) en entornos
  híbridos. Para los usuarios con autenticación sin contraseña, consultar en
  Microsoft Learn el control vigente de remediación del riesgo.

[Referencia de configuración](https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-risk-policies#user-risk-policy-in-conditional-access)
· [Volver al índice](#índice)

---

## Bloquear el flujo de código de dispositivo

### Objetivo

Bloquea el flujo de código de dispositivo. Mantiene únicamente las excepciones
aprobadas para identidades cuya dependencia de ese flujo esté verificada.

**Uso previsto:** Restricción de contención.

**Referencia en DART:** Cloud Identity and Infrastructure Containment.

### Pasos

1. Ir a <https://entra.microsoft.com>
2. Entra ID → Protection → Conditional Access → Policies
3. **New policy**
4. Name: **Bloquear el flujo de código de dispositivo**
5. Users: configurar **Include** y **Exclude** según la sección
   **Configuración**, verificando las cuentas break-glass.
6. Target resources: seleccionar los recursos indicados en **Configuración**.
7. Conditions → **Authentication flows**: seleccionar **Device code flow**; no
   seleccionar **Authentication transfer**.
8. Grant → **Block access** → **Select**
9. Enable policy: **Report-only**
10. Revisar las asignaciones y exclusiones → **Create**. No seleccionar **On**
    antes de completar la validación y obtener la autorización correspondiente.

### Configuración

- Name: Bloquear el flujo de código de dispositivo
- Users: Todos los usuarios. Excluir cuentas de emergencia y las identidades
  identificadas y autorizadas que dependan del flujo de código de dispositivo,
  como las cuentas de recurso de Microsoft Teams Rooms cuya dependencia se haya
  comprobado.
- Target resources: Todos los recursos.
- Conditions: **Authentication flows**: **Device code flow**. No seleccionar
  **Authentication transfer** para esta política.
- Grant: Bloquear acceso.
- Enable policy: **Solo informe (Report-only)** para evaluar el alcance y el
  impacto; pasar a **Activada (On)** únicamente tras la aprobación
  correspondiente.

### Validación e impacto

- **Validación:** Comprobar el bloqueo con una cuenta piloto no excluida.
  Verificar también una sala autorizada y un inicio de sesión mediante un flujo
  de autenticación moderno distinto.
- **Impacto y dependencias:** Registrar el responsable, la justificación y la
  fecha de caducidad de cada excepción. Utilizar un método de autenticación
  alternativo aprobado en las herramientas administrativas y los scripts, cuando
  sea viable.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/policy-block-authentication-flows)
· [Volver al índice](#índice)

---

## Bloquear el acceso a herramientas de Microsoft Graph y Azure Resource Manager

### Objetivo

Restringe el acceso a los tres recursos de la figura 2 de DART, incluido Azure
Resource Manager. No constituye un bloqueo general de Microsoft Graph ni
sustituye los controles sobre identidades de carga de trabajo.

**Uso previsto:** Contención de alto impacto, sujeta a la verificación de los
recursos de la figura 2 de DART.

**Referencia en DART:** Cloud Identity and Infrastructure Containment.

### Pasos

1. Ir a <https://entra.microsoft.com>
2. Entra ID → Protection → Conditional Access → Policies
3. **New policy**
4. Name: **Bloquear el acceso a herramientas de Microsoft Graph y Azure Resource
   Manager**
5. Users: configurar **Include** y **Exclude** según la sección
   **Configuración**, verificando las cuentas break-glass.
6. Target resources → **Select resources**: seleccionar los tres recursos de la
   tabla y verificar sus **Application (client) ID**.
7. Grant → **Block access** → **Select**
8. Enable policy: **Report-only**
9. Revisar las asignaciones y exclusiones → **Create**. No seleccionar **On**
   antes de completar la validación y obtener la autorización correspondiente.

### Configuración

- Name: Bloquear el acceso a herramientas de Microsoft Graph y Azure Resource
  Manager
- Users: La figura incluye a todos los usuarios. En GOL, excluir las cuentas de
  emergencia verificadas; cualquier exclusión adicional requiere revisión del
  IC.
- Target resources: Seleccionar exactamente los tres recursos de la tabla
  siguiente. Verificar su `appId` en el inquilino y la aplicación efectiva de la
  política.
- Conditions: La figura no especifica condiciones adicionales.
- Grant: Bloquear acceso.
- Enable policy: **Solo informe (Report-only)** para evaluar el alcance y el
  impacto; pasar a **Activada (On)** únicamente tras la aprobación
  correspondiente.

### Recursos de la figura 2

| Recurso                            | Application (client) ID                |
| ---------------------------------- | -------------------------------------- |
| Azure Resource Manager             | `797f4846-ba00-4fd7-ba43-dac1f8f63013` |
| Graph Explorer                     | `de8bc8b5-d9f9-48b1-a8ad-b748da725064` |
| Microsoft Graph Command Line Tools | `14d82eec-204b-4c2f-b7e8-296a70dab67e` |

La figura presenta el identificador de Graph Explorer de forma truncada.
Verificar su valor completo en los registros de inicio de sesión y en la
aplicación del inquilino. Utilizar el **Application (client) ID**, no el
**Object ID** del principal de servicio ni el identificador del recurso
Microsoft Graph.

### Validación e impacto

- **Validación:** Probar Graph Explorer, las herramientas de línea de comandos
  de Graph y las operaciones de Azure Resource Manager con una cuenta del grupo
  piloto no excluida. Verificar también el acceso administrativo de emergencia.
- **Impacto y dependencias:** La política **no** equivale a bloquear toda la API
  de Microsoft Graph ni se aplica a solicitudes autenticadas únicamente con
  credenciales de aplicación (_app-only_). La inclusión de Azure Resource
  Manager puede interrumpir operaciones administrativas legítimas en Azure. Si
  un recurso no está disponible en el selector o los registros no confirman la
  aplicación de la política, escalar al IC. No sustituirlo por el recurso
  Microsoft Graph ni ampliar el ámbito a todos los recursos.

[Referencia de configuración](https://techcommunity.microsoft.com/t5/s/gxcuf89792/images/bS00NTgyMDI2LXVjN2tlaw?image-dimensions=771x952&revision=17)
· [Volver al índice](#índice)

---

## Restringir el registro de información de seguridad

### Objetivo

Restringe el registro de información de seguridad a ubicaciones de red
aprobadas. El destino de la política es la acción de registro, no el acceso
general a las aplicaciones.

**Uso previsto:** Restricción de contención.

**Referencia en DART:** Cloud Identity and Infrastructure Containment.

### Pasos

1. Ir a <https://entra.microsoft.com>
2. Entra ID → Protection → Conditional Access → Policies
3. **New policy**
4. Name: **Restringir el registro de información de seguridad**
5. Users: configurar **Include** y **Exclude** según la sección
   **Configuración**, verificando las cuentas break-glass.
6. Target resources → **User actions** → **Register security information**. En
   Conditions → **Network**, incluir cualquier ubicación y excluir las
   ubicaciones aprobadas para registro.
7. Grant → **Block access** → **Select**
8. Enable policy: **Off**. El ámbito **User actions** no admite **Report-only**.
9. Revisar las asignaciones y exclusiones → **Create**. Seleccionar **On**
   únicamente para una prueba piloto o activación autorizada, tras verificar el
   alcance y el acceso de emergencia.

### Configuración

- Name: Restringir el registro de información de seguridad
- Users: Todos los usuarios incluidos en el ámbito del incidente; proteger las
  cuentas de emergencia y verificar el proceso de incorporación de usuarios
  nuevos e invitados.
- Target resources: **User actions** → **Register security information**; no
  seleccionar todos los recursos.
- Conditions: **Network**: incluir cualquier ubicación; excluir las ubicaciones
  con nombre aprobadas para registro.
- Grant: Bloquear el registro desde fuera de esas ubicaciones para implementar
  la restricción de DART. La variante de Microsoft Learn que exige MFA fuera de
  la red autorizada no aplica este bloqueo.
- Enable policy: **Desactivada (Off)** hasta una prueba piloto o activación
  autorizada. **User actions** no admite **Report-only**; verificar el bloqueo
  con un grupo piloto antes de ampliar el alcance.

### Validación e impacto

- **Validación:** Comprobar que el registro de información de seguridad se
  bloquea fuera de las ubicaciones aprobadas y que, dentro de ellas, siguen
  aplicándose los demás controles.
- **Impacto y dependencias:** Verificar el registro combinado, SSPR, Windows
  Hello for Business y macOS Platform SSO, cuando correspondan. Un pase de
  acceso temporal (Temporary Access Pass) no anula un bloqueo basado en la
  ubicación de red.

[Limitación de Report-only para User actions](https://learn.microsoft.com/es-es/entra/identity/conditional-access/concept-conditional-access-report-only)
·
[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-security-info-registration)
· [Volver al índice](#índice)

---

## Bloquear identidades de carga de trabajo desde redes maliciosas

### Objetivo

Bloquea nuevas solicitudes de token de los principales de servicio incluidos
cuando proceden de ubicaciones con nombre que contienen direcciones IP o rangos
confirmados como maliciosos.

**Uso previsto:** Contención del plano de aplicaciones.

**Referencia en DART:** App Plane Containment —
`Block Malicious Workload Identity Network Access`.

### Pasos

1. Ir a <https://entra.microsoft.com>
2. Entra ID → Protection → Conditional Access → Policies
3. **New policy**
4. Name: **Bloquear identidades de carga de trabajo desde redes maliciosas**
5. Workload identities: seleccionar directamente los principales de servicio
   propios compatibles y verificar la cobertura indicada en **Configuración**.
6. Target resources: seleccionar los recursos indicados en **Configuración**.
7. Conditions → **Network**: incluir únicamente las ubicaciones con nombre que
   contienen los rangos maliciosos confirmados; no seleccionar **Any location**.
8. Grant → **Block access** → **Select**
9. Enable policy: **Report-only**
10. Revisar las asignaciones y exclusiones → **Create**. No seleccionar **On**
    antes de completar la validación y obtener la autorización correspondiente.

### Configuración

- Name: Bloquear identidades de carga de trabajo desde redes maliciosas
- Workload identities: Identidades de carga → todos los principales de servicio
  propios compatibles. Verificar la cobertura efectiva conforme a la sección
  «Alcance de las identidades de carga de trabajo».
- Target resources: Todos los recursos.
- Conditions: **Network**: incluir únicamente las ubicaciones con nombre que
  contengan direcciones IP o rangos confirmados como maliciosos; no usar **Any
  location** ni una ubicación corporativa como condición de bloqueo.
- Grant: Bloquear acceso.
- Enable policy: **Solo informe (Report-only)** para evaluar el alcance y el
  impacto; pasar a **Activada (On)** únicamente tras la aprobación
  correspondiente.

### Validación e impacto

- **Validación:** Comprobar en **Service principal sign-ins** que la política se
  aplica a las nuevas solicitudes de token procedentes de los rangos incluidos.
  Utilizar una ubicación de prueba aprobada y confirmar que la política no
  afecta a las redes operativas autorizadas.
- **Impacto y dependencias:** Verificar la vigencia de cada indicador y evaluar
  si las direcciones pertenecen a rangos compartidos. Actualizar la ubicación
  con nombre cuando cambie la evidencia. Este control no sustituye la rotación
  de credenciales ni las restricciones en los recursos de destino.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/workload-identity)
· [Volver al índice](#índice)

---

## Bloquear identidades de carga de trabajo de riesgo alto

### Objetivo

Bloquea nuevas solicitudes de token de los principales de servicio incluidos que
se clasifican con riesgo alto. Es un control independiente del riesgo del
usuario y del riesgo de inicio de sesión.

**Uso previsto:** Contención del plano de aplicaciones.

**Referencia en DART:** App Plane Containment —
`Block Risky Workload Identities`.

### Pasos

1. Ir a <https://entra.microsoft.com>
2. Entra ID → Protection → Conditional Access → Policies
3. **New policy**
4. Name: **Bloquear identidades de carga de trabajo de riesgo alto**
5. Workload identities: seleccionar directamente los principales de servicio
   propios compatibles y verificar la cobertura indicada en **Configuración**.
6. Target resources: seleccionar los recursos indicados en **Configuración**.
7. Conditions → **Service principal risk**: seleccionar **High**; no configurar
   **User risk** ni **Sign-in risk**.
8. Grant → **Block access** → **Select**
9. Enable policy: **Report-only**
10. Revisar las asignaciones y exclusiones → **Create**. No seleccionar **On**
    antes de completar la validación y obtener la autorización correspondiente.

### Configuración

- Name: Bloquear identidades de carga de trabajo de riesgo alto
- Workload identities: Identidades de carga → todos los principales de servicio
  propios compatibles. Verificar la cobertura efectiva conforme a la sección
  «Alcance de las identidades de carga de trabajo».
- Target resources: Todos los recursos.
- Conditions: **Service principal risk**: **High**. No seleccionar **User risk**
  ni **Sign-in risk**.
- Grant: Bloquear acceso.
- Enable policy: **Solo informe (Report-only)** para evaluar el alcance y el
  impacto; pasar a **Activada (On)** únicamente tras la aprobación
  correspondiente.

### Validación e impacto

- **Validación:** Revisar el motivo del riesgo y el resultado de Acceso
  Condicional en **Service principal sign-ins**. Si no se dispone de un evento
  de prueba con riesgo alto, registrar la validación como pendiente.
- **Impacto y dependencias:** Confirmar la licencia Microsoft Entra Workload ID
  Premium y la disponibilidad de las señales de riesgo. Antes de restablecer el
  acceso, investigar el incidente, eliminar la persistencia identificada y
  remediar el riesgo. No reducir el umbral para eludir el proceso de
  remediación.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/workload-identity)
· [Volver al índice](#índice)

---

## Bloquear el acceso a Microsoft 365

### Objetivo

Restringe temporalmente el acceso al conjunto aprobado de recursos de
Microsoft 365. Coordinar su alcance y sus excepciones con
[Bloquear el acceso a recursos no incluidos en el grupo de aplicaciones de Microsoft 365](#bloquear-el-acceso-a-recursos-no-incluidos-en-el-grupo-de-aplicaciones-de-microsoft-365)
antes de activar ambas políticas.

**Uso previsto:** Respuesta de emergencia ante una APT; mantener desactivada
fuera de un incidente autorizado.

**Referencia en DART:** Cloud Identity and Infrastructure Containment.

### Pasos

1. Ir a <https://entra.microsoft.com>
2. Entra ID → Protection → Conditional Access → Policies
3. **New policy**
4. Name: **Bloquear el acceso a Microsoft 365**
5. Users: configurar **Include** y **Exclude** según la sección
   **Configuración**, verificando las cuentas break-glass.
6. Target resources: localizar **Office 365** (nombre del grupo de aplicaciones
   de Microsoft 365 en el selector) si se usa la agrupación completa;
   seleccionar el grupo exacto de aplicaciones de Microsoft 365 acordado con
   [Bloquear el acceso a recursos no incluidos en el grupo de aplicaciones de Microsoft 365](#bloquear-el-acceso-a-recursos-no-incluidos-en-el-grupo-de-aplicaciones-de-microsoft-365).
7. Grant → **Block access** → **Select**
8. Enable policy: **Off** fuera de una emergencia autorizada; seleccionar
   **Report-only** únicamente para la evaluación aprobada.
9. Revisar las asignaciones y exclusiones → **Create**. No seleccionar **On**
   antes de completar la validación y obtener la autorización correspondiente.

### Configuración

- Name: Bloquear el acceso a Microsoft 365
- Users: Todos los usuarios; excluir administradores, cuentas de emergencia y el
  grupo mínimo de personal clave aprobado por el IC.
- Target resources: Microsoft 365: conjunto exacto de recursos acordado con
  [Bloquear el acceso a recursos no incluidos en el grupo de aplicaciones de Microsoft 365](#bloquear-el-acceso-a-recursos-no-incluidos-en-el-grupo-de-aplicaciones-de-microsoft-365).
  Verificar los componentes y las dependencias de Exchange y Teams. Si se
  selecciona el conjunto de aplicaciones como una unidad, la exclusión del
  usuario se aplica a todo ese conjunto dentro de esta política.
- Conditions: Ninguna condición adicional.
- Grant: Bloquear acceso.
- Enable policy: **Desactivada (Off)** fuera de una emergencia autorizada; usar
  **Solo informe (Report-only)** para evaluar el alcance antes de activarla.

### Validación e impacto

- **Validación:** Comprobar que
  [Bloquear el acceso a Microsoft 365](#bloquear-el-acceso-a-microsoft-365)
  bloquea a un usuario sin exclusiones y que no se aplica al personal clave ni a
  las cuentas de emergencia excluidas. Evaluar las políticas
  [Bloquear el acceso a Microsoft 365](#bloquear-el-acceso-a-microsoft-365) y
  [Bloquear el acceso a recursos no incluidos en el grupo de aplicaciones de Microsoft 365](#bloquear-el-acceso-a-recursos-no-incluidos-en-el-grupo-de-aplicaciones-de-microsoft-365)
  de forma conjunta en el grupo piloto y verificar la disponibilidad de los
  canales de comunicación aprobados.
- **Impacto y dependencias:** Una exclusión en
  [Bloquear el acceso a Microsoft 365](#bloquear-el-acceso-a-microsoft-365) no
  anula otros bloqueos ni concede acceso por sí sola. Si el conjunto de
  aplicaciones se selecciona como un único recurso, no describir la exclusión
  como limitada a Teams y Exchange. Utilizar un canal fuera de banda cuando no
  se pueda garantizar la comunicación.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps)
· [Volver al índice](#índice)

---

## Bloquear el acceso a recursos no incluidos en el grupo de aplicaciones de Microsoft 365

### Objetivo

Bloquea el acceso a los recursos no incluidos en el grupo de aplicaciones de
Microsoft 365 definido en
[Bloquear el acceso a Microsoft 365](#bloquear-el-acceso-a-microsoft-365). Es
una medida complementaria y debe evaluarse de forma conjunta con esa política.

**Uso previsto:** Respuesta de emergencia ante una APT; mantener desactivada
fuera de un incidente autorizado.

**Referencia en DART:** Cloud Identity and Infrastructure Containment.

### Pasos

1. Ir a <https://entra.microsoft.com>
2. Entra ID → Protection → Conditional Access → Policies
3. **New policy**
4. Name: **Bloquear el acceso a recursos no incluidos en el grupo de
   aplicaciones de Microsoft 365**
5. Users: configurar **Include** y **Exclude** según la sección
   **Configuración**, verificando las cuentas break-glass.
6. Target resources: incluir **All resources** y excluir exactamente el grupo de
   aplicaciones de Microsoft 365 seleccionado en
   [Bloquear el acceso a Microsoft 365](#bloquear-el-acceso-a-microsoft-365).
7. Grant → **Block access** → **Select**
8. Enable policy: **Off** fuera de una emergencia autorizada; seleccionar
   **Report-only** únicamente para la evaluación aprobada.
9. Revisar las asignaciones y exclusiones → **Create**. No seleccionar **On**
   antes de completar la validación y obtener la autorización correspondiente.

### Configuración

- Name: Bloquear el acceso a recursos no incluidos en el grupo de aplicaciones
  de Microsoft 365
- Users: Todos los usuarios; excluir administradores y cuentas de emergencia.
  Cualquier otra excepción de personal crítico requiere aprobación expresa del
  IC.
- Target resources: Todos los recursos **excepto exactamente** el grupo de
  aplicaciones de Microsoft 365 seleccionado en
  [Bloquear el acceso a Microsoft 365](#bloquear-el-acceso-a-microsoft-365).
- Conditions: Ninguna condición adicional.
- Grant: Bloquear acceso.
- Enable policy: **Desactivada (Off)** fuera de una emergencia autorizada; usar
  **Solo informe (Report-only)** para evaluar el alcance antes de activarla.

### Validación e impacto

- **Validación:** Comprobar que se bloquea el acceso de un usuario sin
  exclusiones a los recursos no incluidos en el ámbito de
  [Bloquear el acceso a Microsoft 365](#bloquear-el-acceso-a-microsoft-365).
  Verificar el resultado de
  [Bloquear el acceso a Microsoft 365](#bloquear-el-acceso-a-microsoft-365) para
  Microsoft 365, el acceso de un miembro del personal clave sin rol
  administrativo y el acceso administrativo de recuperación.
- **Impacto y dependencias:** No activar esta política como sustituto de
  [Bloquear el acceso a Microsoft 365](#bloquear-el-acceso-a-microsoft-365).
  Evaluar ambas políticas y sus dependencias de forma conjunta. Si un canal
  crítico depende de un recurso bloqueado por
  [Bloquear el acceso a recursos no incluidos en el grupo de aplicaciones de Microsoft 365](#bloquear-el-acceso-a-recursos-no-incluidos-en-el-grupo-de-aplicaciones-de-microsoft-365),
  resolver esa dependencia antes de la activación y mantener un canal de
  comunicación alternativo.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps)
· [Volver al índice](#índice)

---

## Bloquear identidades de carga de trabajo

### Objetivo

Bloquea de forma amplia las nuevas solicitudes de token de los principales de
servicio incluidos. Puede interrumpir servicios críticos y no revoca por sí sola
los tokens ya emitidos.

**Uso previsto:** Respuesta de emergencia ante una APT; mantener desactivada
fuera de un incidente autorizado.

**Referencia en DART:** Cloud Identity and Infrastructure Containment.

### Pasos

1. Ir a <https://entra.microsoft.com>
2. Entra ID → Protection → Conditional Access → Policies
3. **New policy**
4. Name: **Bloquear identidades de carga de trabajo**
5. Workload identities: seleccionar directamente los principales de servicio
   propios compatibles y verificar la cobertura indicada en **Configuración**.
6. Target resources: seleccionar los recursos indicados en **Configuración**.
7. Conditions: no agregar condiciones de red ni de riesgo; el bloqueo se aplica
   a los principales de servicio incluidos.
8. Grant → **Block access** → **Select**
9. Enable policy: **Off** fuera de una emergencia autorizada; seleccionar
   **Report-only** únicamente para la evaluación aprobada.
10. Revisar las asignaciones y exclusiones → **Create**. No seleccionar **On**
    antes de completar la validación y obtener la autorización correspondiente.

### Configuración

- Name: Bloquear identidades de carga de trabajo
- Workload identities: Seleccionar todos los principales de servicio propios
  compatibles con la política. Verificar la cobertura conforme a la sección
  «Alcance de las identidades de carga de trabajo».
- Target resources: Todos los recursos.
- Conditions: Ninguna condición adicional.
- Grant: Bloquear acceso.
- Enable policy: **Desactivada (Off)** fuera de una emergencia autorizada; usar
  **Solo informe (Report-only)** para evaluar el alcance antes de activarla.

### Validación e impacto

- **Validación:** Comprobar que se bloquea una nueva solicitud de token de un
  principal de servicio del grupo piloto. Verificar, por separado y en los
  recursos de destino, el uso de tokens emitidos previamente.
- **Impacto y dependencias:** Puede interrumpir canalizaciones de despliegue y
  servicios críticos. El bloqueo no sustituye el aislamiento de recursos ni los
  controles sobre tokens ya emitidos o identidades fuera del ámbito. Acordar con
  el responsable del servicio cómo gestionar las dependencias y en qué orden
  restablecerlas.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/workload-identity)
· [Volver al índice](#índice)

---

## Orden recomendado de despliegue

1. Verificar controles equivalentes de línea base:
   [Exigir MFA para todos los usuarios](#exigir-mfa-para-todos-los-usuarios),
   [Exigir MFA resistente al phishing para administradores](#exigir-mfa-resistente-al-phishing-para-administradores),
   [Exigir MFA por riesgo medio o alto del inicio de sesión](#exigir-mfa-por-riesgo-medio-o-alto-del-inicio-de-sesión)
   y [Bloquear autenticación heredada](#bloquear-autenticación-heredada), en el
   orden del documento base.
2. Evaluar las restricciones para usuarios del incidente:
   [Restringir acceso a ubicaciones corporativas](#restringir-acceso-a-ubicaciones-corporativas),
   [Bloquear usuarios con riesgo alto](#bloquear-usuarios-con-riesgo-alto),
   [Bloquear el flujo de código de dispositivo](#bloquear-el-flujo-de-código-de-dispositivo),
   [Bloquear el acceso a herramientas de Microsoft Graph y Azure Resource Manager](#bloquear-el-acceso-a-herramientas-de-microsoft-graph-y-azure-resource-manager)
   y
   [Restringir el registro de información de seguridad](#restringir-el-registro-de-información-de-seguridad),
   según la evidencia y el impacto.
3. Evaluar la contención de identidades de carga de trabajo:
   [Bloquear identidades de carga de trabajo desde redes maliciosas](#bloquear-identidades-de-carga-de-trabajo-desde-redes-maliciosas)
   y
   [Bloquear identidades de carga de trabajo de riesgo alto](#bloquear-identidades-de-carga-de-trabajo-de-riesgo-alto),
   comprobando la cobertura efectiva.
4. Reservar
   [Bloquear el acceso a Microsoft 365](#bloquear-el-acceso-a-microsoft-365),
   [Bloquear el acceso a recursos no incluidos en el grupo de aplicaciones de Microsoft 365](#bloquear-el-acceso-a-recursos-no-incluidos-en-el-grupo-de-aplicaciones-de-microsoft-365)
   y
   [Bloquear identidades de carga de trabajo](#bloquear-identidades-de-carga-de-trabajo)
   para una emergencia autorizada por el IC. Evaluar
   [Bloquear el acceso a Microsoft 365](#bloquear-el-acceso-a-microsoft-365) y
   [Bloquear el acceso a recursos no incluidos en el grupo de aplicaciones de Microsoft 365](#bloquear-el-acceso-a-recursos-no-incluidos-en-el-grupo-de-aplicaciones-de-microsoft-365)
   conjuntamente y mantener las tres en **Off** fuera de ese escenario.

Este orden no exige activar las 14 políticas: seleccionar únicamente los
controles necesarios y validar las dependencias.

---

## Despliegue y verificación

**Ruta en el portal:** Entra ID → Conditional Access → Policies → New policy.

### 1. Preparación y requisitos previos

Inventariar las políticas vigentes, sus dependencias y sus exclusiones. Si
existe un control equivalente, verificar su eficacia en lugar de duplicarlo.
Comprobar, desde un equipo confiable, el acceso de dos cuentas de emergencia y
la disponibilidad de un canal de comunicación independiente del inquilino de
Microsoft Entra.

Verificar los requisitos de licencia:

- **Microsoft Entra ID P1:** Acceso Condicional para usuarios.
- **Microsoft Entra ID P2 o Microsoft Entra Suite:** señales de riesgo indicadas
  en las políticas correspondientes.
- **Microsoft Entra Workload ID Premium:** creación o modificación de políticas
  aplicables a principales de servicio.

### 2. Evaluación del alcance y del impacto

Utilizar el modo **Solo informe (Report-only)** y revisar los registros de
inicio de sesión del grupo piloto cuando el ámbito lo admita. Para **User
actions**, mantener la política desactivada hasta una prueba piloto autorizada;
este ámbito no admite **Report-only**. **Este modo permite evaluar el resultado
previsto, pero no aplica los controles de bloqueo.** Incluir en la evaluación
cuentas de usuario, administrativas y de emergencia, así como las dependencias
críticas.

Una exclusión en una política no anula los bloqueos establecidos por otra. Si la
urgencia impide completar el ciclo ordinario de pruebas, documentar la decisión
y las salvaguardas con el comandante del incidente (IC), conforme al Plan CSIRT.

### 3. Activación y verificación operativa

El IC autoriza los cambios de alto impacto. Mantener las tres políticas de
emergencia **Desactivadas (Off)** fuera de una emergencia autorizada. Evaluar
las políticas
[Bloquear el acceso a Microsoft 365](#bloquear-el-acceso-a-microsoft-365) y
[Bloquear el acceso a recursos no incluidos en el grupo de aplicaciones de Microsoft 365](#bloquear-el-acceso-a-recursos-no-incluidos-en-el-grupo-de-aplicaciones-de-microsoft-365)
de forma conjunta, incluido el acceso administrativo y la disponibilidad de las
comunicaciones.

Activar únicamente los controles necesarios para el incidente. Registrar la hora
UTC, el identificador de la política, el alcance, las exclusiones, la
autorización y el resultado observado.

### 4. Recuperación y reversión

Retirar gradualmente las restricciones temporales, con autorización del IC, y
supervisar el acceso posterior. Conservar los controles permanentes
equivalentes. Para las identidades de carga de trabajo, correlacionar las
solicitudes de tokens con la auditoría del recurso de destino: **bloquear nuevas
solicitudes no revoca, por sí solo, los tokens ya emitidos.**

Cuando se requiera una reversión, restaurar la configuración anterior aprobada
desde una cuenta administrativa cuyo acceso se haya verificado. Comprobar la
recuperación del servicio y conservar los controles equivalentes de la línea
base. Registrar en el expediente del incidente la autorización del IC y la
evidencia de la reversión.

## Alcance de las identidades de carga de trabajo

DART recomienda incluir todos los **principales de servicio propios** (_service
principals_) compatibles con estas políticas. Aplicar los siguientes criterios
de alcance:

- **Asignación:** si el portal no dispone de un selector global aplicable,
  asignar los principales de servicio directamente y mantener actualizado el
  inventario. La pertenencia a un grupo no implica que la política se aplique al
  principal de servicio.
- **Limitaciones de cobertura:** según
  [Microsoft Learn](https://learn.microsoft.com/entra/identity/conditional-access/workload-identity),
  estas políticas no cubren identidades administradas, aplicaciones SaaS de
  Microsoft o de terceros ni aplicaciones multiinquilino.
- **Controles complementarios:** para las identidades no cubiertas, aplicar
  controles sobre el recurso, la aplicación o los permisos, conforme al playbook
  de respuesta a incidentes.
- **Ubicaciones con nombre:** son objetos auxiliares de configuración; no
  constituyen políticas adicionales.

---

Gol 2026 | Internal Tools
