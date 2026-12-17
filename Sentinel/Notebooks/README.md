# Notebooks de investigacion para Microsoft Sentinel y Defender XDR

Esta carpeta contiene notebooks de Jupyter para investigar eventos DHCP y DNS de Windows Server almacenados en Microsoft Sentinel, y un notebook para investigar una posible intrusion agentica con Defender XDR, AuditLogs y alertas de Microsoft Defender for Cloud. Los notebooks complementan las consultas KQL, las reglas analiticas y la guia operativa del proyecto; no reemplazan el triaje ni el registro de evidencias en el incidente.

## Inicio rapido

1. Elegir un notebook de la tabla inferior y abrirlo con un kernel Python 3.
2. Ajustar los parametros y ejecutar las celdas de arriba hacia abajo.
3. Revisar la KQL generada. Por defecto, ningun notebook se conecta ni ejecuta consultas contra servicios.
4. Para obtener datos, seguir la guia correspondiente:
   - [Notebooks 01 a 08: DHCP y DNS](guia_dhcp_dns.md). Copiar la KQL a Sentinel o habilitar las llamadas MSTICPy comentadas.
   - [Notebook 09: intrusion agentica](guia_intrusion_agentica.md). Configurar las conexiones autorizadas, activar los indicadores de ejecucion y elegir `SELECTED_QUERIES`.
5. Registrar los hallazgos en el incidente y borrar salidas sensibles antes de guardar.

Los notebooks contienen solo instrucciones breves y celdas de trabajo. Las explicaciones, los criterios de interpretacion y las referencias se mantienen en estas guias.

## Objetivo

Ayudar al analista SOC a partir de una IP, hostname, direccion MAC o dominio y avanzar de forma guiada hasta obtener contexto util para una investigacion.

Con estos notebooks se puede:

- Relacionar una IP con una direccion MAC y un hostname mediante DHCP.
- Revisar los dominios consultados por un dispositivo.
- Construir lineas de tiempo de actividad.
- Identificar equipos nuevos, dominios poco frecuentes y respuestas NXDOMAIN.
- Analizar indicios de DGA, tunelizacion o posible exfiltracion mediante DNS.
- Visualizar relaciones entre IP, MAC, hostname y dominio.

## Que se encuentra actualmente en esta carpeta

| Elemento | Contenido |
| --- | --- |
| Nueve archivos `.ipynb` | Ocho investigaciones DHCP/DNS y una investigacion de intrusion agentica con fuentes diferenciadas de Defender XDR y Sentinel. |
| `common/kql_reference.md` | Referencia rapida de las funciones KQL que utilizan los notebooks. |
| `config.sample.json` | Plantilla para indicar el workspace, tenant y periodo de consulta predeterminado. No contiene credenciales. |
| `requirements.txt` | Dependencias Python sugeridas para ejecutar y visualizar los resultados. |
| `README.md` | Explicacion del objetivo, requisitos y orden recomendado de uso. |
| [`guia_dhcp_dns.md`](guia_dhcp_dns.md) | Preparacion, parametros, uso e interpretacion de los notebooks 01 a 08. |
| [`guia_intrusion_agentica.md`](guia_intrusion_agentica.md) | Documentacion completa, correlacion y referencias del notebook 09. |

Los notebooks son plantillas operativas: antes de ejecutarlos se deben configurar los datos del entorno y validar que las tablas y funciones KQL requeridas existan en el workspace.

## Prerequisitos

### Plataforma

- Microsoft Sentinel habilitado sobre un area de trabajo de Log Analytics.
- Logs DHCP y DNS ingestados en tablas como `Event`, `WindowsEvent`, `DnsEvents` o tablas personalizadas.
- Permisos de lectura sobre el area de trabajo.
- Acceso a Microsoft Sentinel Notebooks o un entorno Jupyter equivalente.

### Funciones KQL requeridas para los notebooks DHCP/DNS

Publicar primero estas funciones del repositorio:

1. [`fn_Normalize_Windows_DHCP.kql`](../Funciones/fn_Normalize_Windows_DHCP.kql)
2. [`fn_Normalize_Windows_DNS.kql`](../Funciones/fn_Normalize_Windows_DNS.kql)
3. [`fn_Correlate_DHCP_DNS.kql`](../Funciones/fn_Correlate_DHCP_DNS.kql)

### Paquetes Python sugeridos

Instalar los paquetes de `requirements.txt` segun el entorno donde se ejecuten los notebooks.

## Notebooks incluidos

| Notebook | Uso principal |
| --- | --- |
| `01_investigacion_por_ip.ipynb` | Reconstruir identidad DHCP y actividad DNS desde una IP. |
| `02_investigacion_por_hostname_mac.ipynb` | Seguir un dispositivo por hostname o direccion MAC aunque cambie de IP. |
| `03_posible_tunelizacion_dns.ipynb` | Analizar patrones compatibles con tunelizacion o exfiltracion DNS. |
| `04_dga_nxdomain.ipynb` | Investigar picos de NXDOMAIN y posibles dominios generados automaticamente. |
| `05_dispositivos_nuevos.ipynb` | Identificar equipos nuevos y revisar su actividad DNS inicial. |
| `06_dominios_raros.ipynb` | Encontrar dominios de baja prevalencia y los hosts que los consultaron. |
| `07_linea_base_dns_servidor.ipynb` | Construir linea base de volumen DNS por servidor o controlador de dominio. |
| `08_grafo_ip_mac_host_dominio.ipynb` | Visualizar relaciones entre IP, MAC, host y dominio. |
| [`09_investigacion_intrusion_agentica.ipynb`](09_investigacion_intrusion_agentica.ipynb) | Investigar procesos y archivos de IIS, identidades de carga, cambios en AuditLogs, alertas de Defender for Cloud y actividad posterior a la contencion. |

## Investigacion de intrusion agentica

El notebook 09 es independiente de las funciones DHCP/DNS. Se entrega sin resultados, en modo de vista previa y sin conexiones automaticas. Contiene consultas KQL de solo lectura y ejecucion opcional mediante MSTICPy:

- **Defender XDR:** Advanced Hunting para alertas, procesos, archivos, red, vulnerabilidades e identidades de carga. No requiere que estas tablas esten ingeridas en Sentinel.
- **Sentinel:** `AuditLogs` para cambios de identidad y `SecurityAlert` para alertas de **Microsoft Defender for Cloud**, no Defender for Cloud Apps. Incluye descubrimiento de los nombres reales de producto.
- **Fuentes complementarias:** `AzureActivity`, `AADServicePrincipalSignInLogs` y `AZKVAuditLogs`, sujetas a conectores y diagnosticos habilitados.
- **Ejecucion opcional:** configurar MSTICPy fuera del repositorio y usar una version que admita `M365DGraph`; se rechaza el reemplazo silencioso por MDE. Para XDR, revisar `ThreatHunting.Read.All`, consentimiento y roles. Para Sentinel, verificar permisos de consulta sobre el area de trabajo y cada tabla.
- **Validacion:** comprobar cobertura, frescura y esquema; distinguir consultas fallidas de consultas sin coincidencias. Las consultas de actividad posterior a la contencion requieren la hora UTC y el identificador de objeto del principal de servicio.

Los hallazgos no atribuyen la actividad a ARTEX ni prueban el uso de IA. Contrastar con el [playbook de intrusion agentica](../../IR/Playbooks/Playbook%20IR%20-%20Intrusion%20Agentica.md) y preservar la evidencia fuera del repositorio. Antes de guardar el notebook, borrar cualquier salida sensible.

## Orden recomendado de uso

1. `01_investigacion_por_ip.ipynb`
2. `03_posible_tunelizacion_dns.ipynb`
3. `04_dga_nxdomain.ipynb`
4. `05_dispositivos_nuevos.ipynb`
5. `06_dominios_raros.ipynb`
6. `02_investigacion_por_hostname_mac.ipynb`
7. `07_linea_base_dns_servidor.ipynb`
8. `08_grafo_ip_mac_host_dominio.ipynb`

## Buenas practicas

- Reemplazar todos los valores `REEMPLAZAR_CON_*` antes de ejecutar.
- Ejecutar primero con ventanas pequenas, por ejemplo 24h o 7d.
- Validar falsos positivos antes de convertir hallazgos en reglas analiticas.
- No guardar salidas con datos sensibles dentro del repositorio.
- Documentar hallazgos relevantes en el incidente de Sentinel.

## Relacion con el resto del repositorio

- Las funciones reutilizables estan en [`../Funciones/`](../Funciones/).
- Las busquedas manuales estan en [`../Hunting/`](../Hunting/).
- Las reglas de deteccion estan en [`../Reglas de Analitica/`](../Reglas%20de%20Analitica/).
- La guia general de operacion esta en [`../Guia Operativa/guia_operativa_microsoft_sentinel.md`](../Guia%20Operativa/guia_operativa_microsoft_sentinel.md).
