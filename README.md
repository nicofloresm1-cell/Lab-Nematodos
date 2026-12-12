# Hack The Box Sherlock: Nematodos

Análisis forense de tráfico de red (PCAP) de un equipo Windows infectado con **NetSupport RAT** a través de una falsa actualización (FakeUpdate/ZPHP).

> Este reto no tiene máquina vulnerable que desplegar: se entrega un archivo PCAP y se analiza desde una VM propia (Kali Linux).

---

## 1. Resumen

| Dato | Valor |
|---|---|
| Archivo | `Nematodos.pcap` |
| SHA256 | `a38267943a7bf3b0e445d7e51cb0a68b3dee797d67081bc9a033f73d079c0f50` |
| Paquetes | 26.922 |
| Duración | ~54 min (26/11/2024, 01:49 a 02:43) |
| IP de la víctima | `10.11.26.183` |
| MAC de la víctima | `d0:57:7b:ce:fc:8b` |
| Hostname | `DESKTOP-B8TQK49` |
| Usuario de Windows | `oboomwald` |
| Dominio (visto en Kerberos) | `NEMOTODES.HEALTH` (NetBIOS: `NEMOTODES`) |
| Controlador de dominio | `NEMOTODE-DC` (`10.11.26.3`) |
| Sitio probablemente comprometido | `classicgrand.com` (inferido, ver nota) |
| Dominio malicioso (FakeUpdate/ZPHP) | `modandcrackedapk.com` (inferido, ver nota) |
| C2 | `http://194.180.191.64/fakeurl.htm` |
| Malware | NetSupport RAT |

> **Nota:** todo el tráfico web del PCAP va cifrado (TLS), así que el script inyectado no es visible. La asignación de `classicgrand.com` como sitio comprometido y `modandcrackedapk.com` como dominio malicioso se basa en el orden temporal y en el volumen de datos. Conviene confirmarla con URLScan.io y VirusTotal.

---

## 2. Herramientas usadas

| Herramienta | Para qué se usó |
|---|---|
| **capinfos** | Metadatos del PCAP: nº de paquetes, duración, hash. |
| **tshark** | Wireshark en línea de comandos. Permite filtrar y extraer campos concretos de cada paquete. |
| **Wireshark** | Análisis visual, *Follow Stream* y *Export Objects* (opcional). |
| **sort / uniq / head** | Ordenar, contar y limitar la salida de tshark. |
| **VirusTotal / URLScan.io** | Correlación de IOCs (dominios e IPs) con inteligencia de amenazas. |

Opciones de tshark más usadas: `-r` (leer archivo), `-Y` (filtro de visualización), `-T fields -e <campo>` (imprimir solo esos campos), `-q -z conv,ip` (estadísticas de conversaciones IP).

---

## 3. Análisis paso a paso

### 3.1 Vista general de la captura

```bash
capinfos Nematodos.pcap
```

Da el tamaño, la duración y el SHA256. Con 26 mil paquetes y 21 MB en 54 minutos, el tráfico es bajo pero con paquetes grandes, lo que sugiere descargas.

![capinfos](images/01_capinfos.png)

### 3.2 Identificar a la víctima y las IPs sospechosas

```bash
tshark -r Nematodos.pcap -q -z conv,ip | head -25
```

Lista las conversaciones IP ordenadas por volumen. El host interno `10.11.26.183` aparece en todas, así que es la víctima. Destacan:

- `193.42.38.139`: ~10 MB recibidos (descarga grande).
- `213.246.109.5`: ~3,4 MB recibidos, empieza unos segundos antes.
- `194.180.191.64`: poco volumen, pero dura casi toda la captura (perfil de **beaconing/C2**).
- `10.11.26.3`: tráfico constante durante toda la captura, es el DC/DNS interno.

![Conversaciones IP](images/02_conversaciones_ip.png)

### 3.3 Hostname (descubrimiento pasivo)

```bash
tshark -r Nematodos.pcap -Y "nbns || llmnr || dhcp" -T fields -e ip.src -e nbns.name -e dns.qry.name -e dhcp.option.hostname | sort -u
```

- **NBNS**: protocolo con el que Windows anuncia su nombre NetBIOS.
- **LLMNR**: resolución de nombres local, sin DNS.
- **DHCP**: la opción de hostname revela el nombre del equipo.

Resultado: `DESKTOP-B8TQK49`. Los sufijos `<00>` y `<20>` indican el servicio (estación de trabajo y servidor) y no forman parte del nombre. `NEMOTODES<00>` es el dominio, y `NEMOTODE-DC<20>` en `10.11.26.3` confirma al controlador de dominio.

![NBNS / hostname](images/03_nbns_hostname.png)

### 3.4 MAC de la víctima

```bash
tshark -r Nematodos.pcap -Y "ip.src==10.11.26.183" -T fields -e eth.src | sort | uniq -c | sort -rn | head -3
```

Se cuentan las MAC de origen de los paquetes enviados por la IP de la víctima. Una sola MAC con 11.116 paquetes: `d0:57:7b:ce:fc:8b`.

![MAC de la víctima](images/04_mac_victima.png)

### 3.5 Usuario de Windows (Kerberos)

```bash
tshark -r Nematodos.pcap -Y "kerberos.CNameString" -T fields -e kerberos.msg_type -e kerberos.CNameString -e kerberos.realm | sort -u
```

`CNameString` es el nombre de la cuenta que pide el ticket. Aparece en AS-REQ (10), AS-REP (11) y TGS-REP (13). Las cuentas terminadas en `$` son de equipo; `oboomwald` no, así que es el usuario. El realm es `NEMOTODES.HEALTH`.

![Kerberos / usuario](images/05_kerberos_usuario.png)

### 3.6 DNS: dominios resueltos

```bash
tshark -r Nematodos.pcap -Y "dns.flags.response==1 && dns.a" -T fields -e frame.time_relative -e dns.qry.name -e dns.a | head -60
```

Muestra qué dominios resolvió la víctima y cuándo. Hasta t≈28 s solo hay tráfico de Microsoft. A partir de t≈32,9 s aparecen dominios ajenos:

| t (s) | Dominio | IP |
|---|---|---|
| 32,87 | `classicgrand.com` | 213.246.109.5 |
| 35,78 | `confirmsubscription.com` | 52.8.34.0 / 13.56.30.207 |
| 35,86 | `modandcrackedapk.com` | 193.42.38.139 |
| 67,22 | `geo.netsupportsoftware.com` | Cloudflare |

La consulta a `geo.netsupportsoftware.com` es un indicador típico de NetSupport RAT (geolocalización al arrancar).

![DNS](images/06_dns.png)

### 3.7 SNI de las conexiones TLS

```bash
tshark -r Nematodos.pcap -Y "tls.handshake.type==1 && frame.time_relative > 30 && frame.time_relative < 70" -T fields -e frame.time_relative -e ip.dst -e tls.handshake.extensions_server_name
```

Aunque el contenido va cifrado, el **SNI** (nombre del servidor en el *Client Hello*) es visible. Salida relevante:

```
33.054778   213.246.109.5   classicgrand.com
35.852427   52.8.34.0       confirmsubscription.com
35.945722   193.42.38.139   modandcrackedapk.com
...
48.315771   213.246.109.5   classicgrand.com
62.166627   193.42.38.139   modandcrackedapk.com
```

### 3.8 HTTP y C2

```bash
tshark -r Nematodos.pcap -Y "http.request" -T fields -e frame.time_relative -e ip.dst -e http.host -e http.request.uri -e http.referer | head -40
```

Parte de la salida:

```
67.286490   104.26.1.231    geo.netsupportsoftware.com   /location/loca.asp
67.391300   194.180.191.64  194.180.191.64   http://194.180.191.64/fakeurl.htm
67.588001   194.180.191.64  194.180.191.64   http://194.180.191.64/fakeurl.htm
128.463544  194.180.191.64  194.180.191.64   http://194.180.191.64/fakeurl.htm
188.645216  194.180.191.64  194.180.191.64   http://194.180.191.64/fakeurl.htm
... (una petición cada ~60 s hasta el final)
```

Peticiones periódicas cada ~60 s a `/fakeurl.htm` en una IP que nunca se resolvió por DNS: **beaconing** a un C2 de NetSupport RAT.

---

## 4. Cadena de ataque reconstruida

| Tiempo (s) | Evento | Evidencia |
|---|---|---|
| 0 a 28 | Tráfico normal de Windows/Microsoft | DNS |
| ~33 | La víctima visita `classicgrand.com` (sitio probablemente comprometido) | DNS + SNI |
| ~36 | Conexión a `modandcrackedapk.com` y descarga de ~10 MB (FakeUpdate/ZPHP) | DNS + SNI + conversaciones IP |
| ~62 | Nueva conexión a `modandcrackedapk.com` | SNI |
| ~67 | El cliente consulta `geo.netsupportsoftware.com` | DNS + HTTP |
| ~67 en adelante | Beaconing a `194.180.191.64/fakeurl.htm` cada ~60 s | HTTP |

---

## 5. Indicadores de compromiso (IOCs)

| Tipo | Valor | Rol |
|---|---|---|
| Dominio | `classicgrand.com` | Sitio probablemente comprometido (redirector) |
| IP | `213.246.109.5` | IP de `classicgrand.com` |
| Dominio | `modandcrackedapk.com` | Dominio malicioso (FakeUpdate/ZPHP) |
| IP | `193.42.38.139` | IP de `modandcrackedapk.com` |
| Dominio | `geo.netsupportsoftware.com` | Chequeo de geolocalización de NetSupport |
| IP | `194.180.191.64` | Servidor C2 |
| URL | `http://194.180.191.64/fakeurl.htm` | Endpoint de beaconing del C2 |

Verificación recomendada: buscar estos dominios e IPs en **VirusTotal** y **URLScan.io** y revisar las etiquetas de familia de malware (NetSupport, FakeUpdate, ZPHP).

---

## 6. Respuestas del reto

| Pregunta | Respuesta |
|---|---|
| IP del host infectado | `10.11.26.183` |
| MAC de la víctima | `d0:57:7b:ce:fc:8b` |
| HostName | `DESKTOP-B8TQK49` |
| Cuenta de usuario de Windows | `oboomwald` |
| Dominio malicioso (FakeUpdate/ZPHP) | `modandcrackedapk.com` |
| Sitio probablemente comprometido | `classicgrand.com` |
| C2 (URL completa) | `http://194.180.191.64/fakeurl.htm` |

---

## 7. Aprendizajes

- Con tráfico cifrado, el **SNI**, el DNS y el **orden temporal** bastan para reconstruir la cadena de infección.
- El **beaconing** (intervalos regulares) es una de las señales más claras de un C2.
- NBNS, LLMNR, DHCP y Kerberos permiten identificar equipo y usuario de forma pasiva, sin necesidad de ver el contenido de los paquetes.
