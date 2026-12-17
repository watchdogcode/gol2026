# Acceso Condicional para intrusión agéntica — Proyecto GOL

Esta guía reúne las **14 políticas de Acceso Condicional** recomendadas en la [guía de contención y recuperación de Microsoft DART](https://techcommunity.microsoft.com/blog/microsoft-defender-experts/containment-and-recovery-operation-guidance-in-the-fight-against-agentic-intrusi/4582026#community-4582026-toc-hId--876280001). Establece criterios para que el equipo de respuesta seleccione, configure y verifique los controles aplicables ante una intrusión agéntica en Microsoft Entra ID.

Complementa el [playbook de respuesta a incidentes de GOL](../../../IR/Playbooks/Playbook%20IR%20-%20Intrusion%20Agentica.md) y la [línea base de Acceso Condicional](../Politica%20de%20Acceso%20Condicional.md). **Su contenido es una guía de configuración; no acredita el despliegue de las políticas ni incluye plantillas de importación.**

## Prerrequisitos

- Tener dos cuentas **break-glass** verificadas desde un equipo confiable y excluidas de las políticas para usuarios según el alcance aprobado.
- Iniciar las CAP 01–09 y W01–W02 en **Report-only**. Mantener las CAP A, B y C en **Off** fuera de una emergencia autorizada; evaluarlas en **Report-only** antes de activarlas.
- Verificar licencias: **Entra ID P1** para usuarios; **Entra ID P2 o Entra Suite** para las señales de riesgo correspondientes; **Workload Identities Premium** para principales de servicio.
- Inventariar controles equivalentes, exclusiones y dependencias para evitar duplicados.
- Confirmar un canal de comunicación independiente del inquilino y obtener las autorizaciones correspondientes antes de activar bloqueos.

Los nombres de campos, controles y estados del portal se conservan en inglés, como en la [línea base de Acceso Condicional](../Politica%20de%20Acceso%20Condicional.md). Las CAP 01, 02, 04 y 05 parten de las plantillas del documento base; las demás se configuran mediante **New policy**.

## Índice

- [Despliegue y verificación](#despliegue-y-verificación)
- [Alcance de las identidades de carga](#alcance-de-las-identidades-de-carga)
- [Orden recomendado de despliegue](#orden-recomendado-de-despliegue)

| Política | Finalidad operativa |
|---|---|
| [CAP 01 — MFA para todos los usuarios](#cap-01) | Línea base de autenticación de usuarios. |
| [CAP 02 — MFA resistente al phishing para administradores](#cap-02) | Protección de roles administrativos. |
| [CAP 03 — Restringir acceso a ubicaciones corporativas](#cap-03) | Contención mediante ubicaciones de red corporativas aprobadas. |
| [CAP 04 — Bloquear autenticación heredada](#cap-04) | Bloqueo de clientes heredados. |
| [CAP 05 — Exigir MFA por riesgo de inicio de sesión](#cap-05) | Autenticación multifactor ante riesgo medio o alto del inicio de sesión. |
| [CAP 06 — Bloquear usuarios con riesgo alto](#cap-06) | Bloqueo durante la contención activa y transición a la remediación durante la recuperación. |
| [CAP 07 — Bloquear Device Code Flow](#cap-07) | Bloqueo del flujo de código de dispositivo, con excepciones operativas verificadas. |
| [CAP 08 — Bloquear utilidades de Microsoft Graph](#cap-08) | Restricción de los recursos especificados en la figura 2 de DART, incluido Azure Resource Manager. |
| [CAP 09 — Restringir el registro de información de seguridad](#cap-09) | Registro limitado a ubicaciones aprobadas. |
| [CAP W01 — Bloquear identidades de carga desde redes maliciosas](#cap-w01) | Contención del plano de aplicaciones: `Block Malicious Workload Identity Network Access`. |
| [CAP W02 — Bloquear identidades de carga de riesgo alto](#cap-w02) | Contención del plano de aplicaciones: `Block Risky Workload Identities`. |
| [CAP A — Bloquear acceso a Microsoft 365](#cap-a) | Emergencia ante una amenaza persistente avanzada (APT): conservar únicamente las excepciones aprobadas. |
| [CAP B — Bloquear el acceso fuera del conjunto de Microsoft 365 de CAP A](#cap-b) | Emergencia APT: restricción complementaria de CAP A. |
| [CAP C — Bloquear identidades de carga](#cap-c) | Emergencia APT: bloqueo amplio de nuevas solicitudes de token de los principales de servicio compatibles. |

---

<a id="cap-01"></a>

## CAP 01 — Exigir MFA para todos los usuarios

### Objetivo
Exige autenticación multifactor (MFA) a los usuarios incluidos. Es un control de línea base para reducir el riesgo asociado al uso de credenciales robadas.

**Uso previsto:** Control de línea base.

**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP 1.

### Pasos
1. Ir a https://entra.microsoft.com
2. Entra ID → Protection → Conditional Access
3. **Create new policy from template**
4. Categoría: **Secure foundation**
5. Template: **Require multifactor authentication for all users**
6. Revisar y ajustar el nombre, las asignaciones, las exclusiones y los controles según la sección **Configuración**; mantener **Report-only**.
7. Review + Create

### Configuración
- Name: GOL - CAP 01 - Exigir MFA para todos los usuarios
- Users / Workload identities: Todos los usuarios; excluir cuentas de emergencia verificadas.
- Target resources: Todos los recursos.
- Conditions: Sin filtro de riesgo ni ubicación.
- Grant: Requerir MFA; en GOL, usar la fuerza integrada **Multifactor authentication** si los métodos habilitados son compatibles.
- Enable policy: **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente.

### Validación e impacto

- **Validación:** Comprobar, con una cuenta del grupo piloto cuya sesión aún no satisfaga el requisito de MFA, que se exige un método admitido. Verificar que una cuenta de emergencia excluida conserva el acceso.
- **Impacto y dependencias:** Verificar los escenarios con invitados, los métodos habilitados y el acceso al registro y a la recuperación de credenciales. Si la sesión ya satisface MFA, Entra puede no presentar otra solicitud de autenticación.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-mfa-strength) · [Volver al índice](#índice)

---

<a id="cap-02"></a>

## CAP 02 — Exigir MFA resistente al phishing para administradores

### Objetivo
Exige un método de autenticación multifactor resistente al phishing a los administradores incluidos, para proteger las funciones con mayor impacto sobre el inquilino.

**Uso previsto:** Control prioritario de línea base.

**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP 2.

### Pasos
1. Ir a https://entra.microsoft.com
2. Entra ID → Protection → Conditional Access
3. **Create new policy from template**
4. Categoría: **Protect administrators**
5. Template: **Require phishing-resistant multifactor authentication for administrators**
6. Revisar y ajustar el nombre, las asignaciones, las exclusiones y los controles según la sección **Configuración**; mantener **Report-only**.
7. Review + Create

### Configuración
- Name: GOL - CAP 02 - Exigir MFA resistente al phishing para administradores
- Users / Workload identities: Roles de directorio administrativos aplicables; usar grupos administrados para cubrir perfiles no incluidos en la selección de roles. Excluir cuentas de emergencia.
- Target resources: Todos los recursos.
- Conditions: Sin filtro de riesgo ni ubicación.
- Grant: Requerir fuerza de autenticación **Phishing-resistant MFA**.
- Enable policy: **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente.

### Validación e impacto

- **Validación:** Verificar que un administrador del grupo piloto puede autenticarse mediante FIDO2 u otro método admitido y que los métodos que no cumplen la fuerza de autenticación no satisfacen el control.
- **Impacto y dependencias:** Comprobar la cobertura de las asignaciones elegibles y activas en Privileged Identity Management (PIM), incluidos los roles que no figuran en la plantilla. Registrar y probar los métodos antes de exigirlos.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/policy-admin-phish-resistant-mfa) · [Volver al índice](#índice)

---

<a id="cap-03"></a>

## CAP 03 — Restringir acceso a ubicaciones corporativas

### Objetivo
Limita el acceso a los recursos protegidos a las ubicaciones con nombre corporativas aprobadas. En GOL, su aplicación se circunscribe al conjunto de usuarios y recursos previamente acordado.

**Uso previsto:** Restricción de contención con alcance previamente acordado.

**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP 3.

### Pasos
1. Ir a https://entra.microsoft.com
2. Entra ID → Protection → Conditional Access → Policies
3. **New policy**
4. Name: **GOL - CAP 03 - Restringir acceso a ubicaciones corporativas**
5. Users: configurar **Include** y **Exclude** según la sección **Configuración**, verificando las cuentas break-glass.
6. Target resources: seleccionar los recursos indicados en **Configuración**.
7. Conditions → **Network**: incluir **Any location** y excluir las ubicaciones corporativas aprobadas.
8. Grant → **Block access** → **Select**
9. Enable policy: **Report-only**
10. Revisar las asignaciones y exclusiones → **Create**. No seleccionar **On** antes de completar la validación y obtener la autorización correspondiente.

### Configuración
- Name: GOL - CAP 03 - Restringir acceso a ubicaciones corporativas
- Users / Workload identities: Usuarios y grupos protegidos aprobados por el IC; excluir cuentas de emergencia verificadas.
- Target resources: Recursos definidos para el ámbito afectado; ampliar a todos los recursos únicamente con aprobación explícita.
- Conditions: **Network**: incluir cualquier ubicación; excluir únicamente las ubicaciones con nombre corporativas aprobadas.
- Grant: Bloquear acceso fuera de las ubicaciones corporativas para el ámbito acordado.
- Enable policy: **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente.

### Validación e impacto

- **Validación:** Verificar que el bloqueo no se aplica a un inicio de sesión de prueba desde una salida corporativa aprobada y sí se aplica desde una red no autorizada.
- **Impacto y dependencias:** DART no especifica grupos ni recursos. Esta ficha propone una lista de redes permitidas como implementación de GOL. Verificar las direcciones públicas IPv4 e IPv6 observadas para VPN y servidores proxy, así como el acceso de recuperación. La ubicación de red no acredita, por sí sola, la identidad.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/policy-block-by-location) · [Volver al índice](#índice)

---

<a id="cap-04"></a>

## CAP 04 — Bloquear autenticación heredada

### Objetivo
Bloquea los clientes que utilizan autenticación heredada. Este filtro no incluye a los clientes que utilizan autenticación moderna.

**Uso previsto:** Control de línea base.

**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP 4.

### Pasos
1. Ir a https://entra.microsoft.com
2. Entra ID → Protection → Conditional Access
3. **Create new policy from template**
4. Categoría: **Secure foundation**
5. Template: **Block legacy authentication**
6. Revisar y ajustar el nombre, las asignaciones, las exclusiones y los controles según la sección **Configuración**; mantener **Report-only**.
7. Review + Create

### Configuración
- Name: GOL - CAP 04 - Bloquear autenticación heredada
- Users / Workload identities: Todos los usuarios; excluir las cuentas de emergencia de acuerdo con la línea base GOL, sin habilitarles por ello protocolos heredados.
- Target resources: Todos los recursos.
- Conditions: **Client apps**: seleccionar únicamente **Exchange ActiveSync clients** y **Other clients** (autenticación heredada).
- Grant: Bloquear acceso.
- Enable policy: **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente.

### Validación e impacto

- **Validación:** Comprobar que una conexión de prueba con autenticación heredada queda bloqueada y que una conexión con autenticación moderna no cumple el filtro de esta política.
- **Impacto y dependencias:** Inventariar los equipos, las integraciones y los protocolos heredados antes de activar la política; no establecer excepciones indefinidas. Probar los clientes con autenticación moderna durante la evaluación del grupo piloto.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/policy-block-legacy-authentication) · [Volver al índice](#índice)

---

<a id="cap-05"></a>

## CAP 05 — Exigir MFA por riesgo medio o alto del inicio de sesión

### Objetivo
Exige MFA cuando Microsoft Entra ID Protection clasifica el inicio de sesión como de riesgo medio o alto. Evalúa el evento de autenticación, no el riesgo acumulado de la cuenta.

**Uso previsto:** Contención basada en el riesgo del inicio de sesión (Entra ID Protection).

**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP 5.

### Pasos
1. Ir a https://entra.microsoft.com
2. Entra ID → Protection → Conditional Access
3. **Create new policy from template**
4. Categoría: **Emerging threats**
5. Template: **Require multifactor authentication for risky sign-ins**
6. Revisar y ajustar el nombre, las asignaciones, las exclusiones y los controles según la sección **Configuración**; mantener **Report-only**.
7. Review + Create

### Configuración
- Name: GOL - CAP 05 - Exigir MFA por riesgo medio o alto del inicio de sesión
- Users / Workload identities: Todos los usuarios; excluir cuentas de emergencia verificadas.
- Target resources: Todos los recursos.
- Conditions: **Sign-in risk**: **Medium** y **High**. No configurar **User risk** en esta política.
- Grant: Requerir MFA. No usar esta CAP como sustituto del bloqueo de CAP 06.
- Enable policy: **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente.

### Validación e impacto

- **Validación:** Comprobar, en un evento de prueba clasificado con riesgo medio o alto, que la política exige MFA o registra el requisito como satisfecho.
- **Impacto y dependencias:** Verificar la disponibilidad de Entra ID P2 o Entra Suite y las capacidades aplicables a usuarios invitados. Si CAP 06 bloquea al usuario, el cumplimiento de MFA en CAP 05 no anula ese bloqueo.

[Referencia de configuración](https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-risk-policies#sign-in-risk-policy-in-conditional-access) · [Volver al índice](#índice)

---

<a id="cap-06"></a>

## CAP 06 — Bloquear usuarios con riesgo alto

### Objetivo
Bloquea a los usuarios clasificados con riesgo alto durante la contención activa. Durante la recuperación, sustituir el bloqueo por el control de remediación aprobado.

**Uso previsto:** Contención activa basada en el riesgo del usuario (Entra ID Protection).

**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP 6.

### Pasos
1. Ir a https://entra.microsoft.com
2. Entra ID → Protection → Conditional Access → Policies
3. **New policy**
4. Name: **GOL - CAP 06 - Bloquear usuarios con riesgo alto**
5. Users: configurar **Include** y **Exclude** según la sección **Configuración**, verificando las cuentas break-glass.
6. Target resources: seleccionar los recursos indicados en **Configuración**.
7. Conditions → **User risk**: seleccionar **High**; no configurar **Sign-in risk**.
8. Grant → **Block access** → **Select**
9. Enable policy: **Report-only**
10. Revisar las asignaciones y exclusiones → **Create**. No seleccionar **On** antes de completar la validación y obtener la autorización correspondiente.

### Configuración
- Name: GOL - CAP 06 - Bloquear usuarios con riesgo alto
- Users / Workload identities: Todos los usuarios; excluir cuentas de emergencia verificadas y monitorizar su uso.
- Target resources: Todos los recursos.
- Conditions: **User risk**: **High**. No sustituir por **Sign-in risk**.
- Grant: Bloquear acceso durante el ataque. DART recomienda bloquear el acceso en este escenario, en lugar de exigir una fuerza de autenticación.
- Enable policy: **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente.

### Validación e impacto

- **Validación:** Comprobar que un usuario del grupo piloto clasificado con **User risk** alto queda bloqueado. Un evento con **Sign-in risk** alto no satisface, por sí solo, esta condición.
- **Impacto y dependencias:** Verificar la disponibilidad de Entra ID P2 o Entra Suite. Tras recuperar el control, DART indica sustituir el bloqueo por un cambio seguro de contraseña. Restablecer el control de remediación aprobado por GOL: comprobar el registro de métodos MFA, el autoservicio de restablecimiento de contraseña (SSPR) y, cuando corresponda, la escritura diferida de contraseñas en entornos híbridos. Para los usuarios con autenticación sin contraseña, consultar en Microsoft Learn el control vigente de remediación del riesgo.

[Referencia de configuración](https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-risk-policies#user-risk-policy-in-conditional-access) · [Volver al índice](#índice)

---

<a id="cap-07"></a>

## CAP 07 — Bloquear Device Code Flow

### Objetivo
Bloquea el flujo de código de dispositivo. Mantiene únicamente las excepciones aprobadas para identidades cuya dependencia de ese flujo esté verificada.

**Uso previsto:** Restricción de contención.

**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP 7.

### Pasos
1. Ir a https://entra.microsoft.com
2. Entra ID → Protection → Conditional Access → Policies
3. **New policy**
4. Name: **GOL - CAP 07 - Bloquear Device Code Flow**
5. Users: configurar **Include** y **Exclude** según la sección **Configuración**, verificando las cuentas break-glass.
6. Target resources: seleccionar los recursos indicados en **Configuración**.
7. Conditions → **Authentication flows**: seleccionar **Device code flow**; no seleccionar **Authentication transfer**.
8. Grant → **Block access** → **Select**
9. Enable policy: **Report-only**
10. Revisar las asignaciones y exclusiones → **Create**. No seleccionar **On** antes de completar la validación y obtener la autorización correspondiente.

### Configuración
- Name: GOL - CAP 07 - Bloquear Device Code Flow
- Users / Workload identities: Todos los usuarios. Excluir cuentas de emergencia y las identidades identificadas y autorizadas que dependan del flujo de código de dispositivo, como las cuentas de recurso de Salas de Microsoft Teams cuya dependencia se haya comprobado.
- Target resources: Todos los recursos.
- Conditions: **Authentication flows**: **Device code flow**. No seleccionar **Authentication transfer** para esta política.
- Grant: Bloquear acceso.
- Enable policy: **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente.

### Validación e impacto

- **Validación:** Comprobar el bloqueo con una cuenta piloto no excluida. Verificar también una sala autorizada y un inicio de sesión mediante un flujo de autenticación moderno distinto.
- **Impacto y dependencias:** Registrar el responsable, la justificación y la fecha de caducidad de cada excepción. Utilizar un método de autenticación alternativo aprobado en las herramientas administrativas y los scripts, cuando sea viable.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/policy-block-authentication-flows) · [Volver al índice](#índice)

---

<a id="cap-08"></a>

## CAP 08 — Bloquear utilidades de Microsoft Graph

### Objetivo
Restringe el acceso a los tres recursos de la figura 2 de DART, incluido Azure Resource Manager. No constituye un bloqueo general de Microsoft Graph ni sustituye los controles sobre identidades de carga.

**Uso previsto:** Contención de alto impacto, sujeta a la verificación de los recursos de la figura 2 de DART.

**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP 8.

### Pasos
1. Ir a https://entra.microsoft.com
2. Entra ID → Protection → Conditional Access → Policies
3. **New policy**
4. Name: **GOL - CAP 08 - Bloquear utilidades de Microsoft Graph**
5. Users: configurar **Include** y **Exclude** según la sección **Configuración**, verificando las cuentas break-glass.
6. Target resources → **Select resources**: seleccionar los tres recursos de la tabla y verificar sus **Application (client) ID**.
7. Grant → **Block access** → **Select**
8. Enable policy: **Report-only**
9. Revisar las asignaciones y exclusiones → **Create**. No seleccionar **On** antes de completar la validación y obtener la autorización correspondiente.

### Configuración
- Name: GOL - CAP 08 - Bloquear utilidades de Microsoft Graph
- Users / Workload identities: La figura incluye a todos los usuarios. En GOL, excluir las cuentas de emergencia verificadas; cualquier exclusión adicional requiere revisión del IC.
- Target resources: Seleccionar exactamente los tres recursos de la tabla siguiente. Verificar su `appId` en el inquilino y la aplicación efectiva de la política.
- Conditions: La figura no especifica condiciones adicionales.
- Grant: Bloquear acceso.
- Enable policy: **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente.

### Recursos de la figura 2

| Recurso | Application (client) ID |
|---|---|
| Azure Resource Manager | `797f4846-ba00-4fd7-ba43-dac1f8f63013` |
| Graph Explorer | `de8bc8b5-d9f9-48b1-a8ad-b748da725064` |
| Microsoft Graph Command Line Tools | `14d82eec-204b-4c2f-b7e8-296a70dab67e` |

La figura presenta el identificador de Graph Explorer de forma truncada. Verificar su valor completo en los registros de inicio de sesión y en la aplicación del inquilino. Utilizar el **Application (client) ID**, no el **Object ID** del principal de servicio ni el identificador del recurso Microsoft Graph.

### Validación e impacto

- **Validación:** Probar Graph Explorer, las herramientas de línea de comandos de Graph y las operaciones de Azure Resource Manager con una cuenta del grupo piloto no excluida. Verificar también el acceso administrativo de emergencia.
- **Impacto y dependencias:** La política **no** equivale a bloquear toda la API de Microsoft Graph ni se aplica a solicitudes autenticadas únicamente con credenciales de aplicación (*app-only*). La inclusión de Azure Resource Manager puede interrumpir operaciones administrativas legítimas en Azure. Si un recurso no está disponible en el selector o los registros no confirman la aplicación de la política, escalar al IC. No sustituirlo por el recurso Microsoft Graph ni ampliar el ámbito a todos los recursos.

[Referencia de configuración](https://techcommunity.microsoft.com/t5/s/gxcuf89792/images/bS00NTgyMDI2LXVjN2tlaw?image-dimensions=771x952&revision=17) · [Volver al índice](#índice)

---

<a id="cap-09"></a>

## CAP 09 — Restringir el registro de información de seguridad

### Objetivo
Restringe el registro de información de seguridad a ubicaciones de red aprobadas. El destino de la política es la acción de registro, no el acceso general a las aplicaciones.

**Uso previsto:** Restricción de contención.

**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP 9.

### Pasos
1. Ir a https://entra.microsoft.com
2. Entra ID → Protection → Conditional Access → Policies
3. **New policy**
4. Name: **GOL - CAP 09 - Restringir el registro de información de seguridad**
5. Users: configurar **Include** y **Exclude** según la sección **Configuración**, verificando las cuentas break-glass.
6. Target resources → **User actions** → **Register security information**. En Conditions → **Network**, incluir cualquier ubicación y excluir las ubicaciones aprobadas para registro.
7. Grant → **Block access** → **Select**
8. Enable policy: **Report-only**
9. Revisar las asignaciones y exclusiones → **Create**. No seleccionar **On** antes de completar la validación y obtener la autorización correspondiente.

### Configuración
- Name: GOL - CAP 09 - Restringir el registro de información de seguridad
- Users / Workload identities: Todos los usuarios incluidos en el ámbito del incidente; proteger las cuentas de emergencia y verificar el proceso de incorporación de usuarios nuevos e invitados.
- Target resources: **User actions** → **Register security information**; no seleccionar todos los recursos.
- Conditions: **Network**: incluir cualquier ubicación; excluir las ubicaciones con nombre aprobadas para registro.
- Grant: Bloquear el registro desde fuera de esas ubicaciones para implementar la restricción de DART. La variante de Microsoft Learn que exige MFA fuera de la red autorizada no aplica este bloqueo.
- Enable policy: **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente.

### Validación e impacto

- **Validación:** Comprobar que el registro de información de seguridad se bloquea fuera de las ubicaciones aprobadas y que, dentro de ellas, siguen aplicándose los demás controles.
- **Impacto y dependencias:** Verificar el registro combinado, SSPR, Windows Hello for Business y macOS Platform SSO, cuando correspondan. Un pase de acceso temporal (Temporary Access Pass) no anula un bloqueo basado en la ubicación de red.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/policy-all-users-security-info-registration) · [Volver al índice](#índice)

---

<a id="cap-w01"></a>

## CAP W01 — Bloquear identidades de carga desde redes maliciosas

### Objetivo
Bloquea nuevas solicitudes de token de los principales de servicio incluidos cuando proceden de ubicaciones con nombre que contienen direcciones IP o rangos confirmados como maliciosos.

**Uso previsto:** Contención del plano de aplicaciones.

**Referencia en DART:** App Plane Containment — `Block Malicious Workload Identity Network Access` (W01 es el identificador GOL).

### Pasos
1. Ir a https://entra.microsoft.com
2. Entra ID → Protection → Conditional Access → Policies
3. **New policy**
4. Name: **GOL - CAP W01 - Bloquear identidades de carga desde redes maliciosas**
5. Workload identities: seleccionar directamente los principales de servicio propios compatibles y verificar la cobertura indicada en **Configuración**.
6. Target resources: seleccionar los recursos indicados en **Configuración**.
7. Conditions → **Network**: incluir únicamente las ubicaciones con nombre que contienen los rangos maliciosos confirmados; no seleccionar **Any location**.
8. Grant → **Block access** → **Select**
9. Enable policy: **Report-only**
10. Revisar las asignaciones y exclusiones → **Create**. No seleccionar **On** antes de completar la validación y obtener la autorización correspondiente.

### Configuración
- Name: GOL - CAP W01 - Bloquear identidades de carga desde redes maliciosas
- Users / Workload identities: Identidades de carga → todos los principales de servicio propios compatibles. Verificar la cobertura efectiva conforme a la sección «Alcance de las identidades de carga».
- Target resources: Todos los recursos.
- Conditions: **Network**: incluir únicamente las ubicaciones con nombre que contengan direcciones IP o rangos confirmados como maliciosos; no usar **Any location** ni una ubicación corporativa como condición de bloqueo.
- Grant: Bloquear acceso.
- Enable policy: **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente.

### Validación e impacto

- **Validación:** Comprobar en **Service principal sign-ins** que la política se aplica a las nuevas solicitudes de token procedentes de los rangos incluidos. Utilizar una ubicación de prueba aprobada y confirmar que la política no afecta a las redes operativas autorizadas.
- **Impacto y dependencias:** Verificar la vigencia de cada indicador y evaluar si las direcciones pertenecen a rangos compartidos. Actualizar la ubicación con nombre cuando cambie la evidencia. Este control no sustituye la rotación de credenciales ni las restricciones en los recursos de destino.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/workload-identity) · [Volver al índice](#índice)

---

<a id="cap-w02"></a>

## CAP W02 — Bloquear identidades de carga de riesgo alto

### Objetivo
Bloquea nuevas solicitudes de token de los principales de servicio incluidos que se clasifican con riesgo alto. Es un control independiente del riesgo del usuario y del riesgo de inicio de sesión.

**Uso previsto:** Contención del plano de aplicaciones.

**Referencia en DART:** App Plane Containment — `Block Risky Workload Identities` (W02 es el identificador GOL).

### Pasos
1. Ir a https://entra.microsoft.com
2. Entra ID → Protection → Conditional Access → Policies
3. **New policy**
4. Name: **GOL - CAP W02 - Bloquear identidades de carga de riesgo alto**
5. Workload identities: seleccionar directamente los principales de servicio propios compatibles y verificar la cobertura indicada en **Configuración**.
6. Target resources: seleccionar los recursos indicados en **Configuración**.
7. Conditions → **Service principal risk**: seleccionar **High**; no configurar **User risk** ni **Sign-in risk**.
8. Grant → **Block access** → **Select**
9. Enable policy: **Report-only**
10. Revisar las asignaciones y exclusiones → **Create**. No seleccionar **On** antes de completar la validación y obtener la autorización correspondiente.

### Configuración
- Name: GOL - CAP W02 - Bloquear identidades de carga de riesgo alto
- Users / Workload identities: Identidades de carga → todos los principales de servicio propios compatibles. Verificar la cobertura efectiva conforme a la sección «Alcance de las identidades de carga».
- Target resources: Todos los recursos.
- Conditions: **Service principal risk**: **High**. No seleccionar **User risk** ni **Sign-in risk**.
- Grant: Bloquear acceso.
- Enable policy: **Solo informe (Report-only)** para evaluar el alcance y el impacto; pasar a **Activada (On)** únicamente tras la aprobación correspondiente.

### Validación e impacto

- **Validación:** Revisar el motivo del riesgo y el resultado de Acceso Condicional en **Service principal sign-ins**. Si no se dispone de un evento de prueba con riesgo alto, registrar la validación como pendiente.
- **Impacto y dependencias:** Confirmar la licencia Workload Identities Premium y la disponibilidad de las señales de riesgo. Antes de restablecer el acceso, investigar el incidente, eliminar la persistencia identificada y remediar el riesgo. No reducir el umbral para eludir el proceso de remediación.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/workload-identity) · [Volver al índice](#índice)

---

<a id="cap-a"></a>

## CAP A — Bloquear acceso a Microsoft 365

### Objetivo
Restringe temporalmente el acceso al conjunto aprobado de recursos de Microsoft 365. Coordinar su alcance y sus excepciones con CAP B antes de activar ambas políticas.

**Uso previsto:** Respuesta de emergencia ante una APT; mantener desactivada fuera de un incidente autorizado.

**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP A.

### Pasos
1. Ir a https://entra.microsoft.com
2. Entra ID → Protection → Conditional Access → Policies
3. **New policy**
4. Name: **GOL - CAP A - Bloquear acceso a Microsoft 365**
5. Users: configurar **Include** y **Exclude** según la sección **Configuración**, verificando las cuentas break-glass.
6. Target resources: seleccionar el conjunto exacto de Microsoft 365 acordado con CAP B.
7. Grant → **Block access** → **Select**
8. Enable policy: **Off** fuera de una emergencia autorizada; seleccionar **Report-only** únicamente para la evaluación aprobada.
9. Revisar las asignaciones y exclusiones → **Create**. No seleccionar **On** antes de completar la validación y obtener la autorización correspondiente.

### Configuración
- Name: GOL - CAP A - Bloquear acceso a Microsoft 365
- Users / Workload identities: Todos los usuarios; excluir administradores, cuentas de emergencia y el grupo mínimo de personal clave aprobado por el IC.
- Target resources: Microsoft 365: conjunto exacto de recursos acordado con CAP B. Verificar los componentes y las dependencias de Exchange y Teams. Si se selecciona el conjunto de aplicaciones como una unidad, la exclusión del usuario se aplica a todo ese conjunto dentro de esta política.
- Conditions: Ninguna condición adicional.
- Grant: Bloquear acceso.
- Enable policy: **Desactivada (Off)** fuera de una emergencia autorizada; usar **Solo informe (Report-only)** para evaluar el alcance antes de activarla.

### Validación e impacto

- **Validación:** Comprobar que CAP A bloquea a un usuario sin exclusiones y que no se aplica al personal clave ni a las cuentas de emergencia excluidas. Evaluar las CAP A y B de forma conjunta en el grupo piloto y verificar la disponibilidad de los canales de comunicación aprobados.
- **Impacto y dependencias:** Una exclusión en CAP A no anula otros bloqueos ni concede acceso por sí sola. Si el conjunto de aplicaciones se selecciona como un único recurso, no describir la exclusión como limitada a Teams y Exchange. Utilizar un canal fuera de banda cuando no se pueda garantizar la comunicación.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps) · [Volver al índice](#índice)

---

<a id="cap-b"></a>

## CAP B — Bloquear el acceso fuera del conjunto de Microsoft 365 de CAP A

### Objetivo
Bloquea el acceso a los recursos no incluidos en el conjunto de Microsoft 365 definido en CAP A. Es una medida complementaria y debe evaluarse de forma conjunta con esa política.

**Uso previsto:** Respuesta de emergencia ante una APT; mantener desactivada fuera de un incidente autorizado.

**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP B.

### Pasos
1. Ir a https://entra.microsoft.com
2. Entra ID → Protection → Conditional Access → Policies
3. **New policy**
4. Name: **GOL - CAP B - Bloquear el acceso fuera del conjunto de Microsoft 365 de CAP A**
5. Users: configurar **Include** y **Exclude** según la sección **Configuración**, verificando las cuentas break-glass.
6. Target resources: incluir **All resources** y excluir exactamente el conjunto de Microsoft 365 seleccionado en CAP A.
7. Grant → **Block access** → **Select**
8. Enable policy: **Off** fuera de una emergencia autorizada; seleccionar **Report-only** únicamente para la evaluación aprobada.
9. Revisar las asignaciones y exclusiones → **Create**. No seleccionar **On** antes de completar la validación y obtener la autorización correspondiente.

### Configuración
- Name: GOL - CAP B - Bloquear el acceso fuera del conjunto de Microsoft 365 de CAP A
- Users / Workload identities: Todos los usuarios; excluir administradores y cuentas de emergencia. Cualquier otra excepción de personal crítico requiere aprobación expresa del IC.
- Target resources: Todos los recursos **excepto exactamente** el conjunto de Microsoft 365 seleccionado en CAP A.
- Conditions: Ninguna condición adicional.
- Grant: Bloquear acceso.
- Enable policy: **Desactivada (Off)** fuera de una emergencia autorizada; usar **Solo informe (Report-only)** para evaluar el alcance antes de activarla.

### Validación e impacto

- **Validación:** Comprobar que se bloquea el acceso de un usuario sin exclusiones a los recursos fuera del ámbito de CAP A. Verificar el resultado de CAP A para Microsoft 365, el acceso de un miembro del personal clave sin rol administrativo y el acceso administrativo de recuperación.
- **Impacto y dependencias:** No activar esta política como sustituto de CAP A. Evaluar ambas políticas y sus dependencias de forma conjunta. Si un canal crítico depende de un recurso bloqueado por CAP B, resolver esa dependencia antes de la activación y mantener un canal de comunicación alternativo.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps) · [Volver al índice](#índice)

---

<a id="cap-c"></a>

## CAP C — Bloquear identidades de carga

### Objetivo
Bloquea de forma amplia las nuevas solicitudes de token de los principales de servicio incluidos. Puede interrumpir servicios críticos y no revoca por sí sola los tokens ya emitidos.

**Uso previsto:** Respuesta de emergencia ante una APT; mantener desactivada fuera de un incidente autorizado.

**Referencia en DART:** Cloud Identity and Infrastructure Containment — CAP C.

### Pasos
1. Ir a https://entra.microsoft.com
2. Entra ID → Protection → Conditional Access → Policies
3. **New policy**
4. Name: **GOL - CAP C - Bloquear identidades de carga**
5. Workload identities: seleccionar directamente los principales de servicio propios compatibles y verificar la cobertura indicada en **Configuración**.
6. Target resources: seleccionar los recursos indicados en **Configuración**.
7. Conditions: no agregar condiciones de red ni de riesgo; el bloqueo se aplica a los principales de servicio incluidos.
8. Grant → **Block access** → **Select**
9. Enable policy: **Off** fuera de una emergencia autorizada; seleccionar **Report-only** únicamente para la evaluación aprobada.
10. Revisar las asignaciones y exclusiones → **Create**. No seleccionar **On** antes de completar la validación y obtener la autorización correspondiente.

### Configuración
- Name: GOL - CAP C - Bloquear identidades de carga
- Users / Workload identities: Seleccionar todos los principales de servicio propios compatibles con la política. Verificar la cobertura conforme a la sección «Alcance de las identidades de carga».
- Target resources: Todos los recursos.
- Conditions: Ninguna condición adicional.
- Grant: Bloquear acceso.
- Enable policy: **Desactivada (Off)** fuera de una emergencia autorizada; usar **Solo informe (Report-only)** para evaluar el alcance antes de activarla.

### Validación e impacto

- **Validación:** Comprobar que se bloquea una nueva solicitud de token de un principal de servicio del grupo piloto. Verificar, por separado y en los recursos de destino, el uso de tokens emitidos previamente.
- **Impacto y dependencias:** Puede interrumpir canalizaciones de despliegue y servicios críticos. El bloqueo no sustituye el aislamiento de recursos ni los controles sobre tokens ya emitidos o identidades fuera del ámbito. Acordar con el responsable del servicio cómo gestionar las dependencias y en qué orden restablecerlas.

[Referencia de configuración](https://learn.microsoft.com/entra/identity/conditional-access/workload-identity) · [Volver al índice](#índice)

---

## Orden recomendado de despliegue

1. Verificar controles equivalentes de línea base: CAP 01, CAP 02, CAP 05 y CAP 04, en el orden del documento base.
2. Evaluar las restricciones para usuarios del incidente: CAP 03, CAP 06, CAP 07, CAP 08 y CAP 09, según la evidencia y el impacto.
3. Evaluar la contención de identidades de carga: CAP W01 y CAP W02, comprobando la cobertura efectiva.
4. Reservar CAP A, CAP B y CAP C para una emergencia autorizada por el IC. Evaluar CAP A y CAP B conjuntamente y mantener las tres en **Off** fuera de ese escenario.

Este orden no exige activar las 14 políticas: seleccionar únicamente los controles necesarios y validar las dependencias.

---

## Despliegue y verificación

**Ruta en el portal:** Entra ID → Conditional Access → Policies → New policy.

### 1. Preparación y requisitos previos

Inventariar las políticas vigentes, sus dependencias y sus exclusiones. Si existe un control equivalente, verificar su eficacia en lugar de duplicarlo. Comprobar, desde un equipo confiable, el acceso de dos cuentas de emergencia y la disponibilidad de un canal de comunicación independiente del inquilino de Microsoft Entra.

Verificar los requisitos de licencia:

- **Entra ID P1:** Acceso Condicional para usuarios.
- **Entra ID P2 o Entra Suite:** señales de riesgo indicadas en las políticas correspondientes.
- **Workload Identities Premium:** creación o modificación de políticas aplicables a principales de servicio.

### 2. Evaluación del alcance y del impacto

Utilizar el modo **Solo informe (Report-only)** y revisar los registros de inicio de sesión del grupo piloto. **Este modo permite evaluar el resultado previsto, pero no aplica los controles de bloqueo.** Incluir en la evaluación cuentas de usuario, administrativas y de emergencia, así como las dependencias críticas.

Una exclusión en una política no anula los bloqueos establecidos por otra. Si la urgencia impide completar el ciclo ordinario de pruebas, documentar la decisión y las salvaguardas con el comandante del incidente (IC), conforme al Plan CSIRT.

### 3. Activación y verificación operativa

El IC autoriza los cambios de alto impacto. Mantener las CAP A, B y C **Desactivadas (Off)** fuera de una emergencia autorizada. Evaluar las CAP A y B de forma conjunta, incluido el acceso administrativo y la disponibilidad de las comunicaciones.

Activar únicamente los controles necesarios para el incidente. Registrar la hora UTC, el identificador de la política, el alcance, las exclusiones, la autorización y el resultado observado.

### 4. Recuperación y reversión

Retirar gradualmente las restricciones temporales, con autorización del IC, y supervisar el acceso posterior. Conservar los controles permanentes equivalentes. Para las identidades de carga, correlacionar las solicitudes de tokens con la auditoría del recurso de destino: **bloquear nuevas solicitudes no revoca, por sí solo, los tokens ya emitidos.**

Cuando se requiera una reversión, restaurar la configuración anterior aprobada desde una cuenta administrativa cuyo acceso se haya verificado. Comprobar la recuperación del servicio y conservar los controles equivalentes de la línea base. Registrar en el expediente del incidente la autorización del IC y la evidencia de la reversión.

## Alcance de las identidades de carga

DART recomienda incluir todos los **principales de servicio propios** (*service principals*) compatibles con estas políticas. Aplicar los siguientes criterios de alcance:

- **Asignación:** si el portal no dispone de un selector global aplicable, asignar los principales de servicio directamente y mantener actualizado el inventario. La pertenencia a un grupo no implica que la política se aplique al principal de servicio.
- **Limitaciones de cobertura:** según [Microsoft Learn](https://learn.microsoft.com/entra/identity/conditional-access/workload-identity), estas políticas no cubren identidades administradas, aplicaciones SaaS de Microsoft o de terceros ni aplicaciones multiinquilino.
- **Controles complementarios:** para las identidades no cubiertas, aplicar controles sobre el recurso, la aplicación o los permisos, conforme al playbook de respuesta a incidentes.
- **Ubicaciones con nombre:** son objetos auxiliares de configuración; no constituyen políticas adicionales.

---

Gol 2026 | Internal Tools
