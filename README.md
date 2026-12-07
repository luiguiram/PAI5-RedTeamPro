# PAI 5: RedTeamPro — Guía de Trabajo y Continuación (Security Team 3)

**Equipo:** Security Team 3 (Grupo 3) — INSEGUS Red Team  
**Integrantes:** Kleber Leonardo de Carvalho (`devleocarvalho`), Paula Benítez (`Paula-Benitez`), Luigui Juan Guillermo Ramos (`luiguiram`)  
**Asignatura:** Seguridad en Sistemas Informáticos y en Internet (Curso 2026/2027)  
**Centro:** E.T.S. Ingeniería Informática — Universidad de Sevilla  
**Repositorio Oficial:** [https://github.com/luiguiram/PAI5-RedTeamPro](https://github.com/luiguiram/PAI5-RedTeamPro)  
**Fecha límite de entrega:** Miércoles 16 de diciembre de 2026 a las 23:59 h (`PAI5-ST3.zip` en Enseñanza Virtual)

---

## 1. Estado Actual del Proyecto

| Fase | Estado | Evidencias ya generadas |
| :--- | :---: | :--- |
| **Fase 0 — Laboratorio Aislado** | **Completada** | `evidencias/00_entorno/01_docker_lab.log`, `02_network_isolation.log`, `03_tool_versions.log`, `evidencias/diagramas/lab_architecture.svg` |
| **Fase 1 — Reconocimiento** | **Completada** | `evidencias/01_reconocimiento/01_host_discovery.log`, `02_nmap_full.log`, `03_banners_servicios.log`, `nmap_full.{nmap,xml,gnmap}` |
| **Fase 2 — Análisis de Vulnerabilidades** | **Completada** | `evidencias/02_vulnerabilidades/01_nmap_vuln.log`, `nmap_vuln.xml`, `02_nikto_http.txt`, `03_searchsploit.log` + capturas PNG |
| **Fase 3 — Explotación (mín. 2 vulns)** | **Pendiente** | Guardar logs y configuraciones reproducibles en `evidencias/03_explotacion/` y `scripts/` |
| **Fase 4 — Escalada y Post-Explotación** | **Pendiente** | Guardar evidencias (redactadas) en `evidencias/04_escalada_post/` |
| **Fase 5 — Informe, Auditoría y ZIP** | **Borrador v0.8** | `INFORME-PAI5-ST3.md` e `INFORME-PAI5-ST3.pdf` (10 págs. de cuerpo / 15 totales); pendiente añadir Fases 3–4 y generar `PAI5-ST3.zip` |

---

## 2. Puesta en Marcha del Laboratorio en Cualquier Equipo

El laboratorio se ejecuta en contenedores Docker aislados mediante `lab/docker-compose.yml` sobre la red privada `redteam_isolated_net` (`172.28.0.0/24` con `internal: true`, sin salida a Internet ni exposición de puertos al anfitrión):

- **Atacante (`pai5-attacker`):** `172.28.0.20` (Kali Linux Rolling con Nmap, Metasploit, Nikto, SearchSploit, Hydra, Curl, Netcat, FTP, SMBClient).
- **Objetivo (`pai5-target`):** `172.28.0.10` (`tleemcjr/metasploitable2`).

### Pasos iniciales para colaboradores (`devleocarvalho`, `Paula-Benitez`, `luiguiram`)

1. **Clonar el repositorio y entrar en la carpeta:**
   ```bash
   git clone https://github.com/luiguiram/PAI5-RedTeamPro.git
   cd PAI5-RedTeamPro
   ```
2. **Construir y levantar el laboratorio aislado:**
   ```bash
   cd lab
   docker compose up -d --build
   docker compose ps
   ```
3. **Verificar aislamiento (opcional si ya se validó, recomendado tras recrear):**
   ```bash
   docker exec pai5-attacker /workspace/scripts/00_verify_lab.sh
   ```
4. **Acceder a la terminal del contenedor atacante:**
   ```bash
   docker exec -it pai5-attacker bash
   ```
   Dentro del contenedor, `/workspace/scripts` y `/workspace/evidencias` están montados directamente sobre las carpetas locales del repositorio.

---

## 3. Cómo Continuar con las Fases Pendientes

### Paso A — Registrar evidencias limpias durante las pruebas
Antes de ejecutar cualquier prueba dentro de `pai5-attacker`, graba la sesión de terminal en el directorio correspondiente:
```bash
script -f /workspace/evidencias/<carpeta>/<nombre_prueba>.log
# ... ejecutar la comprobación ...
exit
```

### Paso B — Qué debe quedar documentado en cada carpeta
1. **`evidencias/02_vulnerabilidades/`**
   - Resultados del análisis automatizado de vulnerabilidades (por ejemplo, ejecución de `scripts/02_vuln_scan.sh` o escáneres equivalentes) y correlación de los servicios detectados en `evidencias/01_reconocimiento/02_nmap_full.log` con **CVE, CWE, puntuación CVSS, estado CISA KEV y técnica MITRE ATT&CK**.
2. **`evidencias/03_explotacion/` y `scripts/`**
   - Evidencia reproducible de **al menos dos vulnerabilidades distintas** sobre `172.28.0.10`, incluyendo ficheros de configuración o scripts propios en `scripts/`.
   - Debe quedar demostrado de forma clara el **acceso inicial no autorizado** (`id`, `whoami`, `hostname`).
3. **`evidencias/04_escalada_post/`**
   - Evidencia reproducible de la **escalada de privilegios hasta `root`** (`id` antes y después).
   - *Nota de entorno:* al ejecutarse el objetivo en contenedor Docker, comparte el kernel del anfitrión; por ello la escalada local debe enfocarse en **debilidades de configuración en espacio de usuario** dentro del sistema objetivo (por ejemplo, permisos SUID, servicios o tareas mal configuradas) y no en fallos antiguos del kernel.
   - Comprobación de alcance obtenido en post-explotación (estructura del sistema, ficheros restringidos) **sin volcar credenciales reales**.
4. **`evidencias/capturas/`**
   - Capturas en formato `.png` de todas las fases (entorno aislado, reconocimiento, análisis de vulnerabilidades, cada explotación, escalada a `root` y post-explotación) para embeberlas en el informe PDF.

> **REGLA CRÍTICA — CERO CREDENCIALES:**  
> Está prohibido entregar contraseñas en texto claro, tokens o hashes de `/etc/shadow` sin censurar en logs, capturas, scripts o en el informe. Si alguna salida muestra un dato sensible, sustitúyelo inmediatamente por `[REDACTED]`.

---

## 4. Flujo de Trabajo en Git y Control de Calidad

Al trabajar dentro del contenedor `pai5-attacker` (usuario `root`), los ficheros nuevos en `evidencias/` pueden quedar con propietario `root` en el anfitrión. Antes de hacer `commit`, normaliza permisos, audita credenciales y sube tus cambios:

```bash
# 1. (Si hace falta) devolver la propiedad de evidencias a tu usuario local
sudo chown -R $(id -u):$(id -g) evidencias/

# 2. Auditoría obligatoria de cero credenciales (debe devolver exit 0)
python3 scripts/sanitize_check.py

# 3. Sincronizar y subir cambios al repositorio
git pull --rebase origin main
git add .
git commit -m "docs(pai5): añadir evidencias de fase <X>"
git push origin main
```

---

## 5. Redacción del Informe Final y Empaquetado (`PAI5-ST3.zip`)

Una vez reunidas todas las evidencias en `evidencias/`:

1. **Redactar `INFORME-PAI5-ST3.md`** en la raíz del proyecto respetando la estructura oficial de la asignatura (`Normas del Entregable.txt`):
   - Portada e Índice *(no computan para el límite de páginas)*
   - 1. Resumen ejecutivo *(media página)*
   - 2. Alcance y escenario
   - 3. Metodología y herramientas *(NIST SP 800-115, MITRE ATT&CK y versiones exactas)*
   - 4. Reconocimiento
   - 5. Explotación *(por hallazgo: descripción, CVE/CWE/CVSS, MITRE ATT&CK, PoC y pasos reproducibles)*
   - 6. Escalada de privilegios y post-explotación
   - 7. Plan de mitigación *(una recomendación concreta por cada hallazgo)*
   - 8. Conclusiones
   - Referencias y Anexos *(no computan para el límite de páginas; los anexos solo contienen logs/capturas)*
2. **Compilar el PDF oficial** y verificar que el cuerpo (apartados 1–8) no supera las **20 páginas**:
   ```bash
   python3 generate_pdf.py
   pdfinfo INFORME-PAI5-ST3.pdf
   ```
3. **Detener el laboratorio y generar el ZIP entregable:**
   ```bash
   cd lab && docker compose down && cd ..
   python3 scripts/sanitize_check.py
   cd .. && zip -r PAI5-ST3.zip PAI5-ST3 -x "PAI5-ST3/.git/*" "PAI5-ST3/*__pycache__*" "PAI5-ST3/informe_temp.html"
   unzip -t PAI5-ST3.zip
   ```

---

## 6. Estructura del Repositorio

```text
PAI5-ST3/
├── .gitignore
├── README.md                    # Esta guía de continuación
├── generate_pdf.py              # Compilador Markdown -> PDF (Chromium/Brave headless)
├── lab/
│   ├── Dockerfile.attacker      # Kali Linux Rolling + toolchain de auditoría
│   └── docker-compose.yml       # Red aislada internal:true (172.28.0.0/24)
├── scripts/
│   ├── 00_verify_lab.sh         # Fase 0: prueba de aislamiento y versiones exactas
│   ├── 01_recon.sh              # Fase 1: descubrimiento Nmap completo y banners
│   ├── 02_vuln_scan.sh          # Fase 2: NSE vuln, Nikto y SearchSploit
│   ├── generate_diagrams.py     # Generador de diagramas SVG
│   ├── sanitize_check.py        # Auditoría automática de cero credenciales
│   └── rc/                      # Scripts/configuraciones reproducibles de pruebas
└── evidencias/
    ├── 00_entorno/
    ├── 01_reconocimiento/
    ├── 02_vulnerabilidades/
    ├── 03_explotacion/
    ├── 04_escalada_post/
    ├── capturas/
    └── diagramas/
```
