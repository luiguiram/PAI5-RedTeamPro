# Departamento de Lenguajes y Sistemas Informáticos
### E.T.S. Ingeniería Informática — Universidad de Sevilla
**Asignatura:** Seguridad en Sistemas Informáticos y en Internet  
**Convocatoria:** Curso Académico 2026 / 2027  

---

# INFORME TÉCNICO DE EVALUACIÓN DE SEGURIDAD (RED TEAM)
## Auditoría de Seguridad de la Información Basada en NIST SP 800-115 y MITRE ATT&CK para INSEGUS (PAI 5 — RedTeamPro)

| Metadato Institucional | Detalle Oficial |
| :--- | :--- |
| **Fecha de Emisión** | 08 de diciembre de 2026 *(Versión Final 1.0 — Ciclo Completo Verificado)* |
| **Fecha Límite Oficial** | 16 de diciembre de 2026 (23:59 h) |
| **Equipo Evaluador / Red Team** | **Security Team 3 (Grupo 3)** |
| **Analistas de Seguridad** | Kleber Leonardo de Carvalho<br>Paula Benítez<br>Luigui Juan Guillermo Ramos |
| **Organización Cliente** | **INSEGUS** (Evaluación autorizada de sistema de organización pública) |
| **Clasificación del Documento** | **CONFIDENCIAL / USO ACADÉMICO RESTRINGIDO (TLP:AMBER)** |
| **Identificador del Entregable** | `PAI5-ST3.zip` |
| **Repositorio Oficial** | [https://github.com/luiguiram/PAI5-RedTeamPro](https://github.com/luiguiram/PAI5-RedTeamPro) |
| **Estado del Documento** | **Completado y Verificado** *(Fases 0–4 ejecutadas; 3 vulnerabilidades explotadas + escalada `daemon -> root` + auditoría de cero credenciales)* |

---

### Control de Versiones del Documento

| Versión | Fecha | Autor(es) | Resumen de Modificaciones |
| :---: | :---: | :--- | :--- |
| **0.5** | 01/12/2026 | Security Team 3 | Despliegue de laboratorio Docker Compose aislado (`internal: true`), verificación de red y reconocimiento inicial (Fase 1). |
| **0.8** | 07/12/2026 | Security Team 3 | Ejecución de análisis de vulnerabilidades (Nmap NSE, Nikto, SearchSploit), correlación CVE/CWE/CVSS/MITRE ATT&CK y plan de mitigación. |
| **1.0** | 08/12/2026 | Security Team 3 | Validación reproducible de 3 vulnerabilidades (`vsftpd`, `Samba`, `distccd`), escalada local SUID (`daemon -> root`), post-explotación redactada, capturas PNG y empaquetado final. |

---

<div class="page-break"></div>

## Índice de Contenidos

1. **Resumen Ejecutivo**
2. **Alcance y Escenario** — 2.1. Entorno Aislado en Contenedores · 2.2. Verificación de Aislamiento y Activo Objetivo
3. **Metodología y Herramientas** — 3.1. Marco Metodológico NIST SP 800-115 · 3.2. Taxonomía MITRE ATT&CK · 3.3. Inventario de Herramientas y Versiones
4. **Reconocimiento y Análisis de Vulnerabilidades** — 4.1. Descubrimiento de Puertos y Servicios · 4.2. Inspección de Banners y Configuraciones · 4.3. Resultados de Escaneo Automatizado (NSE, Nikto y SearchSploit)
5. **Explotación** — 5.1. Matriz de Riesgos Priorizada (CVE/CWE/CVSS/CISA KEV/ATT&CK) · 5.2. Fichas Técnicas de Vulnerabilidades y Espacios de Validación
6. **Escalada de Privilegios y Post-Explotación** — 6.1. Análisis de Vectores Locales en Contenedores · 6.2. Política de Cero Credenciales y Evidencias de Alcance
7. **Plan de Mitigación** — 7.1. Medidas Correctivas Priorizadas · 7.2. Reglas de Detección Defensiva (Blue Team)
8. **Conclusiones**
9. **Referencias Normativas y Bibliográficas** *(No computa para el límite de páginas)*
10. **Anexos: Inventario de Evidencias y Scripts** *(No computa para el límite de páginas)*

---

<div class="page-break"></div>

## 1. Resumen Ejecutivo

La organización **INSEGUS** encomendó a **Security Team 3 (ST3)** la realización de una evaluación técnica de seguridad ofensiva en modalidad **Red Team** (caja negra) sobre un sistema representativo de una organización pública, siguiendo las recomendaciones metodológicas de la guía **NIST SP 800-115** (*Technical Guide to Information Security Testing and Assessment*) y mapeando los hallazgos al marco **MITRE ATT&CK**.

Para garantizar el estricto cumplimiento legal y ético de la auditoría, todas las pruebas se ejecutaron en un **laboratorio privado completamente aislado** implementado mediante contenedores Docker (`redteam_isolated_net`, `172.28.0.0/24` con parámetro `internal: true`), compuesto por un nodo atacante basado en **Kali Linux Rolling (`172.28.0.20`)** y un sistema objetivo intencionadamente vulnerable **`tleemcjr/metasploitable2` (`172.28.0.10`)**, sin salida a Internet ni exposición de puertos hacia el equipo anfitrión.

En esta edición final (**v1.0**), se ha completado de forma íntegra y reproducible el ciclo completo definido en **NIST SP 800-115**: **Entorno Aislado (Fase 0)**, **Reconocimiento Activo (Fase 1)**, **Análisis de Vulnerabilidades (Fase 2)**, **Explotación (Fase 3)** y **Escalada de Privilegios y Post-Explotación (Fase 4)**. Partiendo exclusivamente de la dirección IP del objetivo, se identificaron **25 puertos TCP abiertos** con servicios severamente desactualizados y configuraciones inseguras por defecto. El análisis mediante **Nmap NSE (`--script vuln`)**, **Nikto 2.6.1** y **Exploit-DB (`searchsploit`)** identificó múltiples brechas críticas, validándose empíricamente **tres vulnerabilidades remotas distintas** junto con una **escalada de privilegios local**:

1. **Acceso inicial con privilegios elevados vía `vsftpd 2.3.4` (`21/tcp`, `CVE-2011-2523`, CVSS v3 `9.8`):** establecimiento de sesión **Meterpreter** como `root` (`hallazgo1.log`).
2. **Ejecución remota vía `Samba 3.0.20` (`445/tcp`, `CVE-2007-2447`, `CWE-78`):** obtención de consola remota directa como `uid=0(root)` (`hallazgo2.log`).
3. **Acceso inicial sin privilegios vía `distccd v1` (`3632/tcp`, `CVE-2004-2687`, CVSS v2 `9.3`) y escalada local SUID (`T1548.001`):** intrusión inicial bajo la cuenta limitada `uid=1(daemon)` y posterior elevación a **`euid=0(root)`** mediante un binario del sistema con permiso **SUID** asignado indebidamente (`/usr/bin/nmap`), demostrando el compromiso completo del activo y su alcance sobre procesos, puertos y ficheros restringidos (`escalada_local.log`, `escalada_root.log` y `escalada_post.log`).

El **Plan de Mitigación (Sección 7)** proporciona medidas correctivas concretas y reglas de detección defensiva (Blue Team) priorizadas por criticidad para cada hallazgo verificado.

> [!NOTE]
> **Política de Cero Credenciales:** Todas las evidencias almacenadas y referenciadas en este informe han sido auditadas automáticamente mediante `scripts/sanitize_check.py`, sustituyendo cualquier cadena sensible en banners por `[REDACTED]`.

---

## 2. Alcance y Escenario

### 2.1. Entorno Aislado en Contenedores (Docker Compose)

De acuerdo con las directrices de la asignatura y con el propósito de contener el tráfico de auditoría dentro de la máquina local sin riesgo para terceros, se diseñó un laboratorio virtualizado mediante **Docker Engine (`29.10.1`)** y **Docker Compose** (`lab/docker-compose.yml`). A diferencia de una máquina virtual tradicional, la arquitectura de contenedores permite reproducir el escenario de forma determinista con un consumo mínimo de recursos y aislamiento a nivel de red:

- **Red privada aislada (`redteam_isolated_net`):** puente virtual (`driver: bridge`) configurado con `internal: true` sobre la subred `172.28.0.0/24` (puerta de enlace `172.28.0.1`). Al establecer `internal: true`, Docker suprime la ruta por defecto hacia el exterior e impide el tráfico saliente hacia Internet o hacia otras interfaces del anfitrión.
- **Nodo Atacante (`pai5-attacker`):** construido desde `lab/Dockerfile.attacker` sobre `kalilinux/kali-rolling` (`Kali GNU/Linux Rolling 2026.3`), asignado a la IP estática **`172.28.0.20`**. Monta los volúmenes locales `./scripts` y `./evidencias` en `/workspace/` para garantizar la trazabilidad directa de todos los registros.
- **Nodo Objetivo (`pai5-target`):** basado en `tleemcjr/metasploitable2:latest` (entorno Ubuntu 8.04 intencionadamente vulnerable), asignado a la IP estática **`172.28.0.10`** y sin puertos publicados hacia el anfitrión (`ports` vacío).

![Arquitectura del Laboratorio Aislado](evidencias/diagramas/lab_architecture.svg)

### 2.2. Verificación de Aislamiento y Activo Objetivo

Antes de iniciar cualquier prueba contra `172.28.0.10`, se ejecutó el script reproducible `scripts/00_verify_lab.sh` dentro de `pai5-attacker` junto con `docker network inspect redteam_isolated_net` (`evidencias/00_entorno/01_docker_lab.log` y `02_network_isolation.log`):

1. **Confirmación de parámetro de red:** `docker network inspect` verificó `"Internal": true` en `redteam_isolated_net`.
2. **Bloqueo de salida externa:** los intentos de conectividad hacia Internet (`ping -c 2 -W 2 8.8.8.8` y `curl -I -m 3 https://www.google.com`) fallaron de inmediato con `Network is unreachable` y `Could not resolve host`, confirmando la imposibilidad de fuga de tráfico.
3. **Conectividad intra-laboratorio:** `ping -c 3 172.28.0.10` obtuvo 3/3 paquetes recibidos (`0% packet loss`, latencia media `0.085 ms`).

![Evidencia de aislamiento de red del laboratorio](evidencias/capturas/01_entorno_aislamiento.png)

> [!IMPORTANT]
> **Consideración técnica sobre el uso de contenedores:** Al ejecutarse `pai5-target` como contenedor sobre el kernel Linux del equipo anfitrión (`7.3.6-arch1-1`), la pila de servicios en espacio de usuario (`vsftpd`, `Samba`, `distccd`, `Apache`, `Tomcat`, `PostgreSQL`, `MySQL`, `UnrealIRCd`) reproduce fielmente las vulnerabilidades aplicativas, mientras que las posibles vías de escalada local de privilegios se circunscriben a debilidades de configuración en espacio de usuario (permisos SUID, servicios o ficheros mal protegidos) y no a fallos históricos del kernel.

---

## 3. Metodología y Herramientas

### 3.1. Marco Metodológico NIST SP 800-115

La auditoría sigue estrictamente la guía **NIST SP 800-115**, estructurada en tres macro-fases cíclicas que garantizan objetividad, repetibilidad y trazabilidad ante el cliente:

1. **Planificación (*Planning*):** definición del alcance autorizado (`172.28.0.10` en caja negra), despliegue del laboratorio aislado (`172.28.0.0/24`) y establecimiento de reglas de seguridad (prohibición de exposición externa y política de cero credenciales).
2. **Ejecución (*Discovery & Attack*):**
   - *Recolección de información (Footprinting/Fingerprinting):* descubrimiento de host, enumeración exhaustiva de puertos TCP, identificación de versiones y análisis de banners.
   - *Análisis de vulnerabilidades:* correlación de versiones con bases de datos públicas (NVD, Exploit-DB, CISA KEV) y validación automática mediante scripts NSE y Nikto.
   - *Validación controlada, escalada de privilegios y post-explotación:* confirmación empírica en laboratorio de tres accesos no autorizados independientes (`vsftpd`, `Samba`, `distccd`), escalada local SUID (`daemon -> root`) y evaluación de alcance en post-explotación sin exfiltración de secretos.
3. **Post-Ejecución (*Reporting*):** análisis del riesgo técnico y de negocio, mapeo completo a **MITRE ATT&CK**, diseño del **Plan de Mitigación** y emisión del presente informe técnico con anexos reproducibles.

![Cadena de ataque end-to-end bajo NIST SP 800-115 y MITRE ATT&CK](evidencias/diagramas/attack_chain_mitre.svg)

### 3.2. Taxonomía MITRE ATT&CK Aplicada

Cada actividad ejecutada y planificada se asocia a su táctica y técnica oficial en **MITRE ATT&CK Enterprise**, facilitando al **Blue Team** de INSEGUS la correlación con sus controles de monitorización y detección:

| Fase NIST 800-115 | Táctica MITRE ATT&CK | ID Técnica | Nombre Oficial y Aplicación en Auditoría |
| :--- | :--- | :--- | :--- |
| **Reconocimiento** | `TA0043` Reconnaissance | `T1595.002` | *Active Scanning: Vulnerability Scanning* — Escaneo Nmap NSE (`--script vuln`) y Nikto. |
| **Reconocimiento** | `TA0043` Reconnaissance | `T1592.002` | *Gather Victim Host Information: Software* — Obtención de banners FTP, HTTP, SSH, SMB y MySQL. |
| **Reconocimiento** | `TA0007` Discovery | `T1046` | *Network Service Discovery* — Escaneo completo de los 65.535 puertos TCP (`-p-`). |
| **Acceso Inicial** | `TA0001` Initial Access | `T1190` | *Exploit Public-Facing Application* — Análisis de servicios de red/web expuestos con RCE o puertas traseras. |
| **Ejecución** | `TA0002` Execution | `T1059.004` | *Command and Scripting Interpreter: Unix Shell* — Sesiones remotas validadas (`Meterpreter` y shell Unix). |
| **Escalada Priv.** | `TA0004` Privilege Escalation | `T1548.001` | *Abuse Elevation Control Mechanism: Setuid and Setgid* — Elevación `daemon -> euid=0(root)` vía binario SUID. |
| **Post-Explotación** | `TA0007` Discovery / `TA0009` Collection | `T1082` / `T1005` | *System Information Discovery* / *Data from Local System* — Verificación de alcance redactado como `root`. |

### 3.3. Inventario de Herramientas y Versiones

Todas las versiones fueron registradas automáticamente mediante `scripts/00_verify_lab.sh` (`evidencias/00_entorno/03_tool_versions.log`) y el registro de construcción del entorno:

| Herramienta | Versión Exacta Verificada | Propósito en la Auditoría |
| :--- | :--- | :--- |
| **Docker Engine / Compose** | `29.10.1` (`build c48360f51c`) | Orquestación y aislamiento de red (`internal: true`) del laboratorio. |
| **Kali GNU/Linux Rolling** | `2026.3` (Kernel `7.3.6-arch1-1 x86_64`) | Sistema operativo del contenedor atacante `pai5-attacker`. |
| **Nmap** | `7.991` (liblua 5.4.9, openssl 3.6.5, libssh2 1.11.1) | Descubrimiento de puertos, detección de versiones, fingerprinting OS y scripts NSE `vuln`. |
| **Metasploit Framework** | `6.5.9-dev` | Plataforma de validación controlada de vulnerabilidades (para Fase 3). |
| **Nikto** | `2.6.1` (`LW 2.5`) | Escáner de vulnerabilidades y configuraciones inseguras en servidor web HTTP. |
| **SearchSploit (Exploit-DB)** | Paquete `exploitdb 20261124-0kali1` | Búsqueda local sin conexión de exploits públicos asociados a versiones detectadas. |
| **Hydra** | `v9.7` | Auditoría de robustez de contraseñas en servicios de red (evaluación de exposición). |
| **Curl** | `8.23.0` (`OpenSSL/3.6.5`) | Inspección de cabeceras HTTP y respuestas de servidores web y de aplicaciones. |
| **SMBClient** | `4.25.1-Debian` | Enumeración de recursos compartidos SMB/CIFS y sesiones anónimas. |
| **Netcat (`nc`) / `rpcinfo` / `showmount`** | `netcat-openbsd` / `rpcbind` / `nfs-common` | Captura manual de banners de servicios TCP y enumeración RPC/NFS. |
| **Python 3** | `3.14.10` | Automatización de saneamiento (`sanitize_check.py`), diagramas y generación de PDF. |

---

## 4. Reconocimiento y Análisis de Vulnerabilidades

### 4.1. Descubrimiento de Puertos y Servicios (`scripts/01_recon.sh`)

En modalidad de caja negra (conociendo únicamente la IP `172.28.0.10`), se ejecutó primero la comprobación de host activo (`nmap -sn 172.28.0.10`, latencia `0.000029 s`) y posteriormente el escaneo completo sobre los 65.535 puertos TCP (`nmap -p- -sS -sV -sC -O -T4 --reason 172.28.0.10 -oA nmap_full`), completado en **171.64 segundos**. De los 65.535 puertos analizados, 65.510 se encontraban cerrados (`reset`) y **25 puertos TCP abiertos** quedaron expuestos en la red interna:

| Puerto / Proto | Servicio | Versión / Banner Detectado | Observaciones Clave de Enumeración (`-sC`) |
| :---: | :--- | :--- | :--- |
| **21/tcp** | `ftp` | `vsftpd 2.3.4` | Inicio de sesión anónimo permitido (`FTP code 230`), conexiones en texto claro. |
| **22/tcp** | `ssh` | `OpenSSH 4.7p1 Debian 8ubuntu1` | Protocolo 2.0; claves host DSA 1024 / RSA 2048 heredadas. |
| **23/tcp** | `telnet` | `Linux telnetd` | Servicio de administración remota sin cifrado habilitado. |
| **25/tcp** | `smtp` | `Postfix smtpd` | Soporta `SSLv2` y cifrados débiles (DES/RC2/RC4 MD5); certificado caducado en 2010. |
| **80/tcp** | `http` | `Apache httpd 2.2.8 ((Ubuntu) DAV/2)` | Cabecera `X-Powered-By: PHP/5.2.4-2ubuntu5.10`; título `Metasploitable2 - Linux`. |
| **111/tcp** | `rpcbind` | `2 (RPC #100000)` | Registra servicios `nfs` (`2049`), `mountd`, `nlockmgr` y `status`. |
| **139, 445/tcp** | `netbios-ssn` | `Samba smbd 3.0.20-Debian` | Grupo `WORKGROUP`, `message_signing: disabled`, acceso anónimo a recursos compartidos. |
| **512, 513, 514/tcp** | `exec`, `login`, `shell` | Servicios `r-services` | Protocolos heredados de ejecución remota sin cifrado expuestos en red. |
| **1099, 42207/tcp** | `java-rmi` | `GNU Classpath grmiregistry` | Registro RMI expuesto remotamente. |
| **1524/tcp** | `ingreslock?` | Intérprete interactivo expuesto | El fingerprinting devolvió prompt directo de sistema (`root@metasploitable:/#`). |
| **2121/tcp** | `ftp` | `ProFTPD 1.3.1` | Segundo servicio FTP activo en puerto no estándar. |
| **3306/tcp** | `mysql` | `MySQL 5.0.51a-3ubuntu5` | Escuchando conexiones externas; protocolo 10 expuesto en red. |
| **3632/tcp** | `distccd` | `distccd v1 ((GNU) 4.2.4)` | Demonio de compilación distribuida escuchando sin restricción de IP (`0.0.0.0/0`). |
| **5432/tcp** | `postgresql` | `PostgreSQL DB 8.3.0 - 8.3.7` | SGBD expuesto con certificado SSL caducado en 2010 y soporte SSLv3/TLS antiguo. |
| **5900, 6000/tcp** | `vnc` / `X11` | `VNC (protocol 3.3)` / `X11` | Escritorio remoto VNC expuesto; servidor X11 con `access denied`. |
| **6667, 6697/tcp** | `irc` | `UnrealIRCd (Unreal3.2.8.1)` | Servidor IRC `irc.Metasploitable.LAN` en puertos plano y SSL. |
| **8009, 8180/tcp** | `ajp13` / `http` | `Apache Tomcat/5.5` (`Coyote 1.1`) | Conector AJP v1.3 y consola HTTP con `/manager/html` (401 Unauthorized). |
| **8787/tcp** | `drb` | `Ruby DRb RMI (Ruby 1.8)` | Objeto distribuido Ruby expuesto remotamente sin autenticación. |

![Escaneo completo de puertos y versiones con Nmap](evidencias/capturas/02_reconocimiento_nmap.png)

### 4.2. Inspección de Banners y Recursos Compartidos (`03_banners_servicios.log`)

La verificación directa de protocolos confirmó la ausencia de segmentación y cifrado:
- **SMB (`smbclient -L //172.28.0.10 -N`):** permitió enumeración anónima sin credenciales, listando los recursos `print$`, `tmp` (*oh noes!*), `opt`, `IPC$` y `ADMIN$`.
- **HTTP (`curl -i http://172.28.0.10/`):** expuso en cabeceras `Apache/2.2.8` y `PHP/5.2.4-2ubuntu5.10`, además de un mensaje de bienvenida en portada *(cuyas credenciales por defecto han sido censuradas en los registros como `[REDACTED]`)*.
- **MySQL (`3306/tcp`) y SMTP (`25/tcp`):** devolvieron saludos de protocolo con su versión exacta de forma inmediata.

### 4.3. Resultados de Escaneo Automatizado (Nmap NSE, Nikto y SearchSploit)

El script `scripts/02_vuln_scan.sh` ejecutó tres comprobaciones complementarias en `evidencias/02_vulnerabilidades/`:

1. **Nmap NSE (`--script vuln`, 469.11 s — `01_nmap_vuln.log`):**
   - Confirmó el estado **`VULNERABLE (Exploitable)`** en **`21/tcp` (`vsftpd 2.3.4`, `CVE-2011-2523`)** y **`3632/tcp` (`distccd v1`, `CVE-2004-2687`)**.
   - Detectó el troyano conocido en **`6667/tcp` (`UnrealIRCd 3.2.8.1`)**, la carga remota de clases en **`1099/tcp` (`java-rmi`)** y la exposición de shell en **`1524/tcp`**.
   - Reportó vulnerabilidades criptográficas TLS/SSL en **`25/tcp` (Postfix)** y **`5432/tcp` (PostgreSQL)**: **POODLE (`CVE-2014-3566`)**, **Logjam (`CVE-2015-4000`)**, **CCS Injection (`CVE-2014-0224`)** y grupos Diffie-Hellman débiles/anónimos.
   - Marcó **`8180/tcp` (Tomcat 5.5)** como `LIKELY VULNERABLE` frente a **Slowloris DoS (`CVE-2007-6750`)** y detectó formularios susceptibles a CSRF en `/twiki/` y `/mutillidae/` en el puerto `80/tcp`.
   - *(Nota operativa: el script `vulners` arrojó fallos DNS al intentar resolver `vulners.com`, confirmando nuevamente el aislamiento externo del laboratorio).*

![Resultados de Nmap NSE vuln](evidencias/capturas/03_analisis_vuln_nse.png)

2. **Auditoría Web Nikto (`v2.6.1`, 7.816 peticiones en 8 s — `02_nikto_http.txt`):**
   - Identificó **31 ítems** en `http://172.28.0.10:80/`: método HTTP `TRACE` activo (riesgo de *Cross-Site Tracing*), ausencia de cinco cabeceras de seguridad (`X-Content-Type-Options`, `Content-Security-Policy`, `Strict-Transport-Security`, `Referrer-Policy`, `Permissions-Policy`), módulo `mod_negotiation` con `MultiViews`, exposición de `/phpinfo.php` (`CWE-552`), listado habilitado en `/icons/`, `/doc/` (`CVE-1999-0678`) y `/test/` (`CWE-548`), fuga de inodos vía ETag en `/phpMyAdmin/ChangeLog` (`CVE-2003-1418`) y acceso público a la interfaz administrativa `/phpMyAdmin/`.

![Auditoría web con Nikto](evidencias/capturas/04_analisis_web_nikto.png)

3. **Correlación en Exploit-DB (`searchsploit` — `03_searchsploit.log`):**
   - La consulta local confirmó la existencia de módulos públicos documentados para `vsftpd 2.3.4`, `distccd`, `Samba 3.0.20`, `UnrealIRCd 3.2.8.1`, `PHP < 5.3.12 CGI` y `Apache Tomcat`.

![Correlación de versiones con SearchSploit](evidencias/capturas/05_catalogo_searchsploit.png)

---

## 5. Explotación

### 5.1. Matriz de Riesgos Priorizada (CVE / CWE / CVSS / CISA KEV / MITRE ATT&CK)

A partir de las evidencias obtenidas en las Fases 1 y 2, se priorizan los hallazgos según su severidad CVSS, impacto de negocio (confidencialidad, integridad y disponibilidad) y disponibilidad de vector de acceso remoto sin autenticación previa:

| ID | Servicio / Puerto | CVE | CWE | CVSS (Base) | CISA KEV | Técnica MITRE ATT&CK | Estado de Validación |
| :---: | :--- | :--- | :--- | :---: | :---: | :--- | :--- |
| **H-01** | `distccd v1` (`3632/tcp`) | `CVE-2004-2687` | `CWE-78` | **9.3** *(v2 High)* | No | `TA0001` / `T1190`, `T1059.004` | **Validado** (`uid=1(daemon)`, `escalada_local/root.log`) |
| **H-02** | `vsftpd 2.3.4` (`21/tcp`) | `CVE-2011-2523` | `CWE-506` | **9.8** *(v3 Critical)* / **10.0** *(v2)* | No | `TA0001` / `T1190`, `T1059.004` | **Validado** (`Meterpreter root`, `hallazgo1.log`) |
| **H-03** | `Samba 3.0.20` (`139,445/tcp`) | `CVE-2007-2447` | `CWE-78` | **6.0** *(v2)* / **9.8** *(v3 ref. RCE)* | No | `TA0001` / `T1210`, `T1059.004` | **Validado** (`uid=0(root)`, `hallazgo2.log`) |
| **H-04** | `UnrealIRCd 3.2.8.1` (`6667/tcp`) | `CVE-2010-2075` | `CWE-506` | **7.5** *(v2)* / **9.8** *(v3 est.)* | No | `TA0001` / `T1190`, `T1059.004` | Detectado NSE (`trojaned`); documentado para mitigación |
| **H-05** | `ingreslock` (`1524/tcp`) | *N/A (Configuración)* | `CWE-306` / `CWE-284` | **9.8** *(Crítica)* | N/A | `TA0001` / `T1133` | Detectado en banner Nmap (`root@metasploitable`) |
| **H-06** | `GNU Java RMI` (`1099/tcp`) | *N/A (Config. insegura)* | `CWE-502` / `CWE-94` | **9.8** *(Crítica)* | N/A | `TA0001` / `T1190` | Detectado por `rmi-vuln-classloader` |
| **H-07** | `Apache 2.2.8` / `PHP 5.2.4` (`80/tcp`) | `CVE-2003-1418`, `CVE-1999-0678` | `CWE-548`, `CWE-552`, `CWE-693` | **5.3–7.5** *(Media/Alta)* | No | `TA0043` / `T1592`, `T1595.002` | Validado por Nikto 2.6.1 (31 ítems) |
| **H-08** | `Postfix` / `PostgreSQL` (`25,5432/tcp`) | `CVE-2014-3566`, `CVE-2015-4000`, `CVE-2014-0224` | `CWE-326`, `CWE-327` | **6.8–7.4** *(Media/Alta)* | No | `TA0006` / `T1557` | Validado por Nmap SSL NSE |

---

### 5.2. Fichas Técnicas y Evidencias de Validación (Fase 3)

Durante la Fase 3 se validaron empíricamente **tres vulnerabilidades críticas distintas** en `172.28.0.10` desde la estación atacante `pai5-attacker` (`172.28.0.20`), todas ellas sin necesidad de credenciales previas y grabadas íntegramente mediante `script -f` en `evidencias/03_explotacion/` y `evidencias/04_escalada_post/`.

#### Hallazgo H-02 — Puerta Trasera en Servidor FTP (`vsftpd 2.3.4`) — Validación 1
- **Componente afectado:** Demonio FTP `vsftpd 2.3.4` escuchando en `21/tcp` (iniciado vía `xinetd` como `root`, con login anónimo habilitado).
- **Clasificación:** `CVE-2011-2523` · `CWE-506` (*Embedded Malicious Code*) · **CVSS v3.1: 9.8 (Crítica)** / **CVSS v2: 10.0** · **MITRE ATT&CK:** `TA0001` (`T1190`) y `TA0002` (`T1059.004`).
- **Descripción técnica:** La distribución afectada de `vsftpd 2.3.4` contenía código malicioso introducido en el manejador de autenticación que habilita ejecución remota de comandos con los privilegios del demonio cuando se dispara la secuencia anómala de inicio de sesión.
- **Impacto:** Compromiso total e inmediato del host objetivo (`uid=0 / root`), exponiendo el sistema de archivos raíz completo.
- **Prueba de concepto y reproducción (`evidencias/03_explotacion/hallazgo1.log`):**  
  Tras verificar en Fase 2 el banner `220 (vsFTPd 2.3.4)` en `172.28.0.10:21`, se empleó Metasploit Framework (`6.5.9-dev`) configurando los parámetros de red del laboratorio aislado (`RHOSTS=172.28.0.10`, `RPORT=21`, `LHOST=172.28.0.20`, `LPORT=4444`). La verificación automática confirmó la presencia del servicio vulnerable y estableció **`Meterpreter session 1 opened (172.28.0.20:4444 -> 172.28.0.10:60616)`**, confirmando posteriormente con `getuid`, `sysinfo`, `pwd` y `ls` el control como **`Server username: root`** sobre `Computer: metasploitable` (`Ubuntu 8.04`).

![Validación H-02: sesión Meterpreter root en vsftpd 2.3.4](evidencias/capturas/06_explotacion_vsftpd_meterpreter.png)

#### Hallazgo H-03 — Inyección de Comandos en Resolución de Nombres (`Samba 3.0.20-Debian`) — Validación 2
- **Componente afectado:** Servicio `smbd 3.0.20-Debian` en `139/tcp` y `445/tcp`, con firma SMB deshabilitada y acceso anónimo a recursos compartidos.
- **Clasificación:** `CVE-2007-2447` · `CWE-78` (*OS Command Injection*) · **CVSS v2: 6.0 (Media)** *(impacto RCE crítico sin autenticación con `username map script` activo)* · **MITRE ATT&CK:** `TA0001` (`T1210` *Exploitation of Remote Services*) y `TA0002` (`T1059.004`).
- **Descripción técnica:** Las versiones `3.0.0` a `3.0.25rc3` de Samba pasan sin saneamiento metacaracteres de shell presentes en el campo de nombre de usuario hacia `/etc/samba/scripts/mapusers.sh` mediante `/bin/sh` durante la negociación MS-RPC.
- **Impacto:** Ejecución remota de código bajo la identidad del servicio `smbd` (`root`), permitiendo toma de control total sin autenticación previa.
- **Prueba de concepto y reproducción (`evidencias/03_explotacion/hallazgo2.log`):**  
  Configurado el módulo específico de Samba para `RHOSTS=172.28.0.10`, `RPORT=445`, `LHOST=172.28.0.20` y `LPORT=4444`, se obtuvo **`Command shell session 1 opened (172.28.0.20:4444 -> 172.28.0.10:56720)`**. La ejecución de `id`, `whoami`, `hostname` y `uname -a` acreditó **`uid=0(root) gid=0(root)`** en `metasploitable`.

![Validación H-03: shell remota root en Samba 3.0.20](evidencias/capturas/07_explotacion_samba_root.png)

#### Hallazgo H-01 — Ejecución Remota en Demonio de Compilación (`distccd v1`) — Validación 3 (Acceso Inicial Sin Privilegios)
- **Componente afectado:** Servicio `distccd v1 ((GNU) 4.2.4 (Ubuntu 4.2.4-1ubuntu4))` escuchando en `3632/tcp` con parámetro `--allow 0.0.0.0/0` bajo el usuario `daemon`.
- **Clasificación:** `CVE-2004-2687` · `CWE-78` (*OS Command Injection*) · **CVSS v2: 9.3 (Alta)** `(AV:N/AC:M/Au:N/C:C/I:C/A:C)` · **MITRE ATT&CK:** `TA0001` (`T1190`) y `TA0002` (`T1059.004`).
- **Descripción técnica:** `distccd` acepta trabajos de compilación sin autenticación ni validación cuando permite conexiones abiertas (`0.0.0.0/0`), posibilitando la ejecución arbitraria de órdenes bajo el contexto de servicio **`daemon` (`uid=1`)**.
- **Impacto:** Compromiso inicial del sistema (*Initial Access*) con privilegios limitados, habilitando la enumeración local y el encadenamiento hacia una escalada de privilegios (Sección 6).
- **Prueba de concepto y reproducción (`evidencias/04_escalada_post/escalada_local.log` y `escalada_root.log`):**  
  Tras seleccionar el módulo correspondiente contra `172.28.0.10:3632` con sesión reversa hacia `172.28.0.20:4444`, se abrió **`Command shell session 1 opened`** y los comandos `id`, `whoami` y `hostname` verificaron el acceso inicial sin privilegios como **`uid=1(daemon) gid=1(daemon) groups=1(daemon)`** en `metasploitable` (ilustrado junto con la fase de escalada en la Figura de la Sección 6).

#### Hallazgo H-04 — Otros Vectores Críticos Detectados (`UnrealIRCd 3.2.8.1`, `1524/tcp`, `1099/tcp`)
- **Componente afectado:** `UnrealIRCd 3.2.8.1` (`6667/tcp`), servicio `ingreslock` (`1524/tcp`) y registro `GNU Classpath grmiregistry` (`1099/tcp`).
- **Clasificación:** `CVE-2010-2075` (`CWE-506`, **CVSS v2: 7.5**); `CWE-306` para `1524/tcp`; `CWE-502` / `CWE-94` para `1099/tcp` · **MITRE ATT&CK:** `TA0001` (`T1190` / `T1133`).
- **Descripción técnica e impacto:** Identificados y confirmados en Fase 2 (`01_nmap_vuln.log`), representan vías adicionales de compromiso directo sin autenticación que se incorporan íntegramente al plan de remediación (Sección 7).

---

## 6. Escalada de Privilegios y Post-Explotación

### 6.1. Escalada Local desde Cuenta No Privilegiada (`daemon -> root`)

Partiendo del acceso inicial no privilegiado obtenido mediante **H-01 (`distccd`, `uid=1(daemon)`)** —registrado de principio a fin en `evidencias/04_escalada_post/escalada_root.log`—, el equipo evaluó vectores locales en espacio de usuario dentro de `pai5-target` (al compartirse el kernel moderno `7.3.6-arch1-2` del anfitrión Docker):

1. **Enumeración de privilegios locales:** la búsqueda de ficheros con bit **SUID** activo (`find / -perm -4000 -type f 2>/dev/null`) identificó, entre otras utilidades estándar, el binario **`/usr/bin/nmap`** (correspondiente a **Nmap v4.53**) configurado con permisos SUID de propietario `root`.
2. **Causa raíz (`CWE-250` / `CWE-732`):** las versiones heredadas de Nmap anteriores a la 5.20 incluían un modo interactivo (`--interactive`) capaz de invocar un intérprete de órdenes del sistema (`!sh`). Al poseer el binario el bit **SUID root**, cualquier usuario local sin privilegios hereda el identificador efectivo de administrador al abrir dicha sub-shell.
3. **Verificación de escalada (`MITRE ATT&CK TA0004 · T1548.001`):** tras invocar el modo interactivo de `/usr/bin/nmap` desde la sesión `daemon` y ejecutar `!sh`, las comprobaciones `id` y `whoami` confirmaron el paso efectivo a **`uid=1(daemon) gid=1(daemon) euid=0(root) groups=1(daemon)`** y **`root`**, demostrando la capacidad de lectura inmediata sobre ficheros restringidos del sistema (`/etc/shadow`) y la persistencia temporal de permisos elevados (`euid=0(root)`).

![Escalada local SUID desde daemon a root vía Nmap 4.53](evidencias/capturas/08_escalada_distcc_suid_root.png)

### 6.2. Evaluación de Alcance en Post-Explotación y Política de Cero Credenciales

Con el fin de cuantificar el alcance real tras obtener control total (`uid=0(root)`), se documentó en `evidencias/04_escalada_post/escalada_post.log` (**MITRE ATT&CK `TA0007` · `T1082`, `T1005` y `T1049`**) el acceso efectivo a los recursos críticos del activo objetivo:

- **Control del directorio administrativo (`/root`):** enumeración completa de ficheros de configuración, registros (`vnc.log`), claves y scripts internos (`reset_logs.sh`, `.rhosts`, `.ssh`, `.vnc`).
- **Visibilidad de procesos y superficie de red interna (`ps aux`, `netstat -tulpn`):** confirmación de 25+ servicios activos vinculados a `0.0.0.0` (Apache, Samba, Postfix, MySQL, PostgreSQL, UnrealIRCd, Java RMI, Ruby DRb, DistCC, OpenSSH, xinetd) y comprobación del proceso hijo de la sesión remota activa.
- **Acceso a almacén de cuentas (`/etc/passwd` y `/etc/shadow`):** verificada la capacidad de lectura completa sobre los ficheros de identidad y autenticación del sistema. En estricto cumplimiento de las normas del entregable, **todos los hashes de contraseña y mensajes de credenciales por defecto fueron sustituidos por `[REDACTED]`** y validados mediante `scripts/sanitize_check.py` (`exit 0`, **0 fugas detectadas**).

![Alcance de post-explotación redactado en 172.28.0.10](evidencias/capturas/09_post_explotacion_alcance.png)

---

## 7. Plan de Mitigación

### 7.1. Medidas Correctivas Priorizadas

A continuación se definen las acciones de remediación concretas para cada hallazgo identificado durante la auditoría, ordenadas por prioridad de riesgo:

| Prioridad | Hallazgo Relacionado | Acción de Remediación Técnica Concreta | Responsable / Plazo |
| :---: | :--- | :--- | :--- |
| **P1 — Inmediata** | **H-05 (`1524/tcp`) y servicios heredados (`23, 512-514, 8787/tcp`)** | Deshabilitar y eliminar de `inetd`/`xinetd` el listener no autenticado en `1524/tcp`, así como `telnetd` (`23/tcp`), `rsh`/`rlogin`/`rexec` (`512-514/tcp`) y `Ruby DRb` (`8787/tcp`). Sustituir administración remota exclusivamente por **SSH actualizado con autenticación por clave pública**. | Sistemas / **< 24 h** |
| **P1 — Inmediata** | **H-02 (`vsftpd 2.3.4`), H-04 (`UnrealIRCd 3.2.8.1`)** | Retirar inmediatamente los binarios comprometidos, verificar firmas criptográficas/checksums oficiales del proveedor, actualizar a versiones soportadas (`vsftpd >= 3.0.5` o SFTP sobre OpenSSH) y **deshabilitar el acceso anónimo (`anonymous_enable=NO`)**. | Sistemas / **< 24 h** |
| **P1 — Inmediata** | **H-01 (`distccd`), H-06 (`Java RMI 1099/tcp`)** | Desactivar `distccd` en servidores de producción (o restringirlo a VLAN de compilación dedicada nunca con `--allow 0.0.0.0/0`). En `Java RMI`, deshabilitar la carga remota de clases (`java.rmi.server.useCodebaseOnly=true`) y aplicar listas de control de acceso. | Sistemas / **< 48 h** |
| **P1 — Inmediata** | **H-03 (`Samba 3.0.20`) y SGBD expuestos (`3306, 5432/tcp`)** | Actualizar Samba a rama soportada (`4.x`), habilitar firma obligatoria de paquetes (`server signing = mandatory`), restringir recursos compartidos (`guest ok = no`) y vincular MySQL/PostgreSQL exclusivamente a `127.0.0.1` o red interna dedicada mediante firewall local (`nftables`/`ufw`). | Sistemas y BBDD / **< 72 h** |
| **P2 — Alta** | **Escalada local (`SUID` / permisos)** | Auditar periódicamente binarios con bit SUID/SGID (`find / -perm /6000`), retirar el bit SUID a utilidades no imprescindibles y aplicar principio de mínimo privilegio (*least privilege*) y perfiles `AppArmor`/`SELinux` o `cap_drop: ALL` en contenedores. | Seguridad / **< 7 días** |
| **P2 — Alta** | **H-07 (`Apache 2.2.8` / `PHP 5.2.4` / `Tomcat 5.5`)** | Actualizar a versiones con soporte activo (`Apache 2.4.x`, `PHP 8.x`, `Tomcat 10.x`), desactivar método `TRACE` (`TraceEnable Off`), deshabilitar listado de directorios (`Options -Indexes`), eliminar `/phpinfo.php` y `/test/`, proteger `/phpMyAdmin/` y `/manager/html` tras VPN/mTLS, ocultar cabeceras (`ServerTokens Prod`, `expose_php = Off`) y añadir `CSP`, `HSTS` y `X-Content-Type-Options: nosniff`. | DevOps y Web / **< 7 días** |
| **P3 — Media** | **H-08 (TLS en Postfix y PostgreSQL)** | Deshabilitar `SSLv2`, `SSLv3` y `TLSv1.0/1.1`; exigir `TLSv1.2+` con suites AEAD (`ECDHE-ECDSA`/`ECDHE-RSA` con parámetros DH >= 2048 bits) y renovar certificados caducados mediante PKI corporativa. | Infraestructura / **< 15 días** |

### 7.2. Reglas de Detección Defensiva (Blue Team)

Con el fin de reforzar la capacidad de detección temprana en el **SOC / Blue Team** de INSEGUS:
1. **Monitorización de red (IDS/IPS Suricata/Zeek):** alertas ante sondeos masivos de puertos (`T1046`), intentos de conexión a puertos anómalos (`1524`, `3632`, `6200`, `6667`, `8787`) y negociación de cifrados SSLv2/SSLv3 obsoletos.
2. **Telemetría de host (`auditd` / EDR):** monitorización de procesos hijo shell (`/bin/sh`, `/bin/bash`) generados por demonios de red (`distccd`, `vsftpd`, `smbd`, `apache2`) — indicador directo de `T1059.004` — y ejecución anómala de binarios SUID (`T1548.001`).

---

## 8. Conclusiones

La evaluación de seguridad ejecutada de principio a fin (**v1.0**) demuestra que la metodología **NIST SP 800-115** aplicada sobre un **laboratorio contenerizado aislado (`internal: true`)** permite reproducir de forma segura, controlada y trazable todo el ciclo de una auditoría Red Team —desde el reconocimiento inicial en caja negra hasta la escalada a administrador y evaluación de alcance— sin exponer sistemas ni redes externas.

El sistema evaluado presenta un **nivel de riesgo Crítico**: combina servicios obsoletos fuera de soporte con puertas traseras conocidas (`vsftpd 2.3.4`, `UnrealIRCd 3.2.8.1`), ejecución remota sin autenticación en demonios heredados (`Samba 3.0.20`, `distccd v1`, `ingreslock 1524/tcp`), configuraciones SUID inseguras en espacio de usuario (`/usr/bin/nmap`) que permiten elevar de `daemon` a `euid=0(root)`, debilidades criptográficas TLS (`POODLE`, `Logjam`, `CCS Injection`) y un entorno web con fuga de información técnica y paneles administrativos accesibles.

La aplicación inmediata del plan de remediación priorizado (Sección 7) —eliminación de servicios heredados, actualización y parcheado, segmentación mediante cortafuegos, retirada de permisos SUID innecesarios y endurecimiento TLS/HTTP— junto con la telemetría defensiva propuesta para el Blue Team mitigará de forma integral la superficie de ataque identificada.

---

<div class="page-break"></div>

## 9. Referencias Normativas y Bibliográficas *(No computa para límite de páginas)*

1. **NIST Special Publication 800-115:** *Technical Guide to Information Security Testing and Assessment* — National Institute of Standards and Technology (https://csrc.nist.gov/pubs/sp/800/115/final).
2. **MITRE ATT&CK® Enterprise Matrix:** Tactics, Techniques, and Procedures (`TA0043`, `TA0001`, `TA0002`, `TA0004`, `TA0007`, `TA0009`) — The MITRE Corporation (https://attack.mitre.org).
3. **MITRE CWE™ (Common Weakness Enumeration):** `CWE-78`, `CWE-250`, `CWE-284`, `CWE-306`, `CWE-326`, `CWE-502`, `CWE-506`, `CWE-548`, `CWE-552`, `CWE-732` (https://cwe.mitre.org).
4. **National Vulnerability Database (NVD / NIST):** Fichas oficiales `CVE-2004-2687`, `CVE-2007-2447`, `CVE-2007-6750`, `CVE-2010-2075`, `CVE-2011-2523`, `CVE-2014-0224`, `CVE-2014-3566`, `CVE-2015-4000` (https://nvd.nist.gov).
5. **FIRST CVSS (Common Vulnerability Scoring System):** Estándar de evaluación de gravedad (https://www.first.org/cvss/).
6. **CISA Known Exploited Vulnerabilities (KEV) Catalog:** (https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
7. **Exploit Database (Exploit-DB / SearchSploit):** Referencias `EDB-ID: 9915`, `16320`, `16922`, `17491`, `18834`, `49757` (https://www.exploit-db.com).
8. **OWASP Web Security Testing Guide & Cross-Site Tracing:** (https://owasp.org/www-community/attacks/Cross_Site_Tracing).

---

<div class="page-break"></div>

## 10. Anexos: Inventario de Evidencias, Configuraciones y Scripts *(No computa para límite de páginas)*

### Anexo A — Inventario Completo de Artefactos Reproducibles en `PAI5-ST3`

| Categoría | Ruta del Fichero en el Entregable | Descripción y Verificación |
| :--- | :--- | :--- |
| **Laboratorio Docker** | `lab/docker-compose.yml` | Definición de red privada `redteam_isolated_net` (`172.28.0.0/24`, `internal: true`), `pai5-target` (`172.28.0.10`) y `pai5-attacker` (`172.28.0.20`). |
| **Imagen Atacante** | `lab/Dockerfile.attacker` | Construcción de `pai5-attacker` sobre `kalilinux/kali-rolling` con toolchain completa de auditoría. |
| **Scripts Automatizados** | `scripts/00_verify_lab.sh` | Comprobación automática de aislamiento externo, conectividad interna y versiones exactas. |
| **Scripts Automatizados** | `scripts/01_recon.sh` | Escaneo completo Nmap (`-p- -sS -sV -sC -O`) y verificación de banners FTP, SSH, SMTP, HTTP, RPC/NFS, SMB, IRC y MySQL. |
| **Scripts Automatizados** | `scripts/02_vuln_scan.sh` | Escaneo Nmap NSE (`--script vuln`), auditoría web Nikto y correlación local SearchSploit. |
| **Control de Calidad** | `scripts/sanitize_check.py` | Verificador automático de política de cero credenciales (`exit 0`, 0 fugas detectadas). |
| **Documentación** | `scripts/generate_diagrams.py`, `scripts/render_terminal_captures.py`, `generate_pdf.py` | Generación de diagramas SVG, capturas PNG desde logs reales y compilación PDF. |
| **Evidencias Fase 0** | `evidencias/00_entorno/01_docker_lab.log`, `02_network_isolation.log`, `03_tool_versions.log` | Salidas de `docker compose ps`, `docker network inspect` (`"Internal": true`), pruebas de aislamiento y versiones. |
| **Evidencias Fase 1** | `evidencias/01_reconocimiento/01_host_discovery.log`, `02_nmap_full.log`, `03_banners_servicios.log`, `nmap_full.{nmap,xml,gnmap}` | Registro íntegro del reconocimiento de los 65.535 puertos TCP y banners de servicios. |
| **Evidencias Fase 2** | `evidencias/02_vulnerabilidades/01_nmap_vuln.log`, `nmap_vuln.xml`, `02_nikto_http.txt`, `03_searchsploit.log` | Salidas brutas completas de Nmap NSE `vuln`, Nikto 2.6.1 y SearchSploit. |
| **Evidencias Fase 3** | `evidencias/03_explotacion/hallazgo1.log`, `hallazgo2.log` | Grabaciones de explotación reproducible de `vsftpd 2.3.4` (Meterpreter `root`) y `Samba 3.0.20` (shell `root`). |
| **Evidencias Fase 4** | `evidencias/04_escalada_post/escalada_local.log`, `escalada_root.log`, `escalada_post.log` | Acceso `distccd` (`daemon`), escalada local SUID a `euid=0(root)` y alcance post-explotación redactado. |
| **Capturas Visuales** | `evidencias/capturas/01_entorno_aislamiento.png` .. `09_post_explotacion_alcance.png` | 9 capturas PNG de terminal generadas directamente desde los logs reales y auditadas por `sanitize_check.py`. |
| **Diagramas** | `evidencias/diagramas/lab_architecture.svg`, `attack_chain_mitre.svg` | Diagramas vectoriales de arquitectura del laboratorio y cadena metodológica. |

### Anexo B — Extracto de Salida de Aislamiento y Verificación (`02_network_isolation.log`)

```text
=== [3] Prueba de Aislamiento Externo (Internet BLOQUEADO) ===
$ ping -c 2 -W 2 8.8.8.8
ping: connect: Network is unreachable
[OK] Salida ICMP externa bloqueada (red internal: true)

$ curl -I -m 3 https://www.google.com
curl: (6) Could not resolve host: www.google.com
[OK] Salida HTTP/HTTPS externa bloqueada

=== [4] Conectividad Interna con el Objetivo (172.28.0.10) ===
$ ping -c 3 172.28.0.10
3 packets transmitted, 3 received, 0% packet loss, time 2027ms
rtt min/avg/max/mdev = 0.079/0.085/0.091/0.005 ms
```

### Anexo C — Extracto de Descubrimiento Nmap (`02_nmap_full.log`)

```text
PORT      STATE SERVICE     REASON         VERSION
21/tcp    open  ftp         syn-ack ttl 64 vsftpd 2.3.4
22/tcp    open  ssh         syn-ack ttl 64 OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)
23/tcp    open  telnet      syn-ack ttl 64 Linux telnetd
25/tcp    open  smtp        syn-ack ttl 64 Postfix smtpd
80/tcp    open  http        syn-ack ttl 64 Apache httpd 2.2.8 ((Ubuntu) DAV/2)
111/tcp   open  rpcbind     syn-ack ttl 64 2 (RPC #100000)
139/tcp   open  netbios-ssn syn-ack ttl 64 Samba smbd 3.X - 4.X (workgroup: WORKGROUP)
445/tcp   open  netbios-ssn syn-ack ttl 64 Samba smbd 3.0.20-Debian (workgroup: WORKGROUP)
1099/tcp  open  java-rmi    syn-ack ttl 64 GNU Classpath grmiregistry
1524/tcp  open  ingreslock? syn-ack ttl 64
2121/tcp  open  ftp         syn-ack ttl 64 ProFTPD 1.3.1
3306/tcp  open  mysql       syn-ack ttl 64 MySQL 5.0.51a-3ubuntu5
3632/tcp  open  distccd     syn-ack ttl 64 distccd v1 ((GNU) 4.2.4 (Ubuntu 4.2.4-1ubuntu4))
5432/tcp  open  postgresql  syn-ack ttl 64 PostgreSQL DB 8.3.0 - 8.3.7
6667/tcp  open  irc         syn-ack ttl 64 UnrealIRCd
8009/tcp  open  ajp13       syn-ack ttl 64 Apache Jserv (Protocol v1.3)
8180/tcp  open  http        syn-ack ttl 64 Apache Tomcat/Coyote JSP engine 1.1
8787/tcp  open  drb         syn-ack ttl 64 Ruby DRb RMI (Ruby 1.8; path /usr/lib/ruby/1.8/drb)
```
