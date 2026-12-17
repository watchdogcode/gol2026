# Guia de investigacion DHCP y DNS

Los notebooks 01 a 08 generan consultas KQL en vista previa. Los requisitos y la preparacion estan en el [README](README.md).

## Uso practico

1. Abrir el notebook que corresponda al caso y seleccionar un kernel Python 3.
2. Ajustar los valores `REEMPLAZAR_CON_*` y las ventanas en las celdas de consulta. Si un parametro aparece en varias consultas, usar el mismo valor en todas.
3. Ejecutar las celdas en orden y copiar la KQL generada al area de trabajo de Sentinel.
4. Para consultar desde Python, configurar la conexion MSTICPy de la primera celda y descomentar la llamada `qry_prov.exec_query(...)` necesaria. Estas llamadas estan desactivadas por defecto.
5. Las celdas de analisis local de los notebooks 03 y 08 son ejemplos opcionales: requieren cargar primero `tunnel_df` o `graph_df`, respectivamente, y descomentar el ejemplo.

En 03 y 04, conservar el marcador de IP opcional para no filtrar por IP; en 03, conservar tambien el marcador de dominio opcional para no filtrar por dominio. No sustituir estos marcadores por una cadena vacia.

Las consultas son plantillas de investigacion: una anomalia no confirma compromiso. Verificar contexto, cobertura y falsos positivos antes de escalar.

## Investigacion por IP con DHCP y DNS

### Objetivo

Reconstruir que dispositivo uso una IP y que actividad DNS genero durante una ventana de investigacion.

### Entradas esperadas

- `TargetIp`: IP investigada.
- `Lookback`: ventana de tiempo.

### Secciones

1. Historial DHCP.
2. Linea de tiempo DHCP + DNS.
3. Dominios consultados.
4. NXDOMAIN y senales anomalas.

## Investigacion por hostname o direccion MAC

### Objetivo

Seguir un dispositivo aunque cambie de IP, usando identidad DHCP y actividad DNS correlacionada.

### Entradas esperadas

- `TargetHost` o `TargetMac`.
- `Lookback`: ventana de tiempo.

### Secciones

1. IPs usadas.
2. Scopes DHCP.
3. Actividad DNS por IP.
4. Cambios anormales.

## Investigacion de posible tunelizacion DNS

### Objetivo

Analizar patrones compatibles con C2, tunelizacion o exfiltracion por DNS.

### Entradas esperadas

- IP, hostname o dominio raiz.
- Ventana de tiempo.

### Secciones

1. Longitud de consultas.
2. Proporcion TXT.
3. Subdominios distintos.
4. Ejemplos de consultas.

## Investigacion de DGA y NXDOMAIN

### Objetivo

Identificar clientes con alto volumen de respuestas NXDOMAIN o dominios fallidos distintos.

### Entradas esperadas

- IP opcional.
- Ventana de tiempo.

### Secciones

1. NXDOMAIN por cliente.
2. Dominios fallidos distintos.
3. Tendencia por hora.
4. Candidatos a DGA.

## Dispositivos nuevos o no inventariados

### Objetivo

Identificar dispositivos nuevos observados por DHCP y revisar su comportamiento DNS inicial.

### Entradas esperadas

- Ventana de linea base.
- Ventana reciente de deteccion.

### Secciones

1. Nuevas direcciones MAC o hostnames.
2. Primeras IPs observadas.
3. Actividad DNS inicial.
4. Priorizacion de riesgo.

## Dominios raros y baja prevalencia

### Objetivo

Encontrar dominios consultados por pocos clientes y enriquecerlos con identidad DHCP.

### Entradas esperadas

- Ventana de tiempo.
- Minimo y maximo de clientes por dominio.

### Secciones

1. Prevalencia de dominios.
2. Hosts que consultaron dominios raros.
3. Tipos de consulta.
4. Evidencia para escalamiento.

## Linea base DNS por servidor

### Objetivo

Crear una linea base de volumen y comportamiento DNS por servidor DNS o controlador de dominio.

### Entradas esperadas

- Ventana de tiempo.
- Granularidad temporal.

### Secciones

1. Consultas por servidor.
2. NXDOMAIN por servidor.
3. Tipos de consulta.
4. Clientes mas activos.

## Grafo IP - MAC - Host - Dominio

### Objetivo

Visualizar relaciones entre IPs, direcciones MAC, hostnames y dominios consultados.

### Entradas esperadas

- IP, hostname, direccion MAC o dominio.
- Ventana de tiempo.

### Secciones

1. Extraccion de relaciones.
2. Construccion de aristas.
3. Grafo con networkx.
4. Nodos mas conectados.

## Registro del incidente

Registrar en el incidente, no en el notebook:

- Hallazgos principales.
- Entidades relevantes: IP, hostname, direccion MAC y dominio.
- Evidencia KQL utilizada y periodo consultado.
- Recomendacion: cerrar, monitorear, escalar o proponer contencion.

Preservar evidencias en almacenamiento autorizado y borrar salidas sensibles antes de guardar el notebook.
