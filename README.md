# PAI 5: RedTeamPro — Guía de Trabajo y Continuación (Security Team 3)

**Equipo:** Security Team 3 (Grupo 3) — INSEGUS Red Team  
**Integrantes:** Kleber Leonardo de Carvalho (`devleocarvalho`), Paula Benítez (`Paula-Benitez`), Luigui Juan Guillermo Ramos (`luiguiram`)  
**Asignatura:** Seguridad en Sistemas Informáticos y en Internet (Curso 2026/2027)  
**Centro:** E.T.S. Ingeniería Informática — Universidad de Sevilla  
**Repositorio Oficial:** [https://github.com/luiguiram/PAI5-RedTeamPro](https://github.com/luiguiram/PAI5-RedTeamPro)  
**Fecha límite de entrega:** Miércoles 16 de diciembre de 2026 a las 23:59 h (`PAI5-ST3.zip` en Enseñanza Virtual)

---

## 1. Estado Actual del Proyecto

> **IMPORTANTE:** Las Fases **0, 1 y 2 ya están completadas**, verificadas y documentadas en el informe borrador **v0.8** (`INFORME-PAI5-ST3.md` e `INFORME-PAI5-ST3.pdf`). **NO hace falta repetir** `00_verify_lab.sh`, `01_recon.sh` ni `02_vuln_scan.sh`.

| Fase | Estado | Evidencias ya generadas / Pendientes |
| :--- | :---: | :--- |
| **Fase 0 — Laboratorio Aislado** | **Completada** | `evidencias/00_entorno/*.log`, `evidencias/diagramas/lab_architecture.svg`, `capturas/01_entorno_aislamiento.png` |
| **Fase 1 — Reconocimiento** | **Completada** | `evidencias/01_reconocimiento/*`, `capturas/02_reconocimiento_nmap.png` |
| **Fase 2 — Análisis de Vulnerabilidades** | **Completada** | `evidencias/02_vulnerabilidades/*`, `capturas/03_analisis_vuln_nse.png`, `04_analisis_web_nikto.png`, `05_catalogo_searchsploit.png` |
| **Fase 3 — Explotación (mín. 2 vulns)** | **Pendiente** | **Falta grabar:** `evidencias/03_explotacion/hallazgo1.log`, `hallazgo2.log` (+ scripts/configs en `scripts/` y capturas `.png`) |
| **Fase 4 — Escalada y Post-Explotación** | **Pendiente** | **Falta grabar:** `evidencias/04_escalada_post/escalada_post.log` (+ captura `.png` censurada) |
| **Fase 5 — Informe Final y ZIP** | **Borrador v0.8** | `INFORME-PAI5-ST3.md` / `.pdf` (10 págs. de cuerpo / 15 totales). Pendiente rellenar bloques `[PENDIENTE]` -> v1.0 y generar `PAI5-ST3.zip` |

---

## 2. Qué Falta Exactamente (Grabaciones de Fases 3 y 4)

### Paso 1 — Entrar al contenedor atacante (si no estás ya dentro)
Si el laboratorio no estuviera levantado (en otro equipo del grupo), arráncalo primero con `cd lab && docker compose up -d --build`. Después entra al contenedor atacante (`172.28.0.20`):

```bash
docker exec -it pai5-attacker bash
```

El objetivo autorizado dentro de la red aislada `redteam_isolated_net` (`internal: true`) es **`172.28.0.10`**.

---

### Paso 2 — Cómo usar `script -f` correctamente para grabar las 3 sesiones que faltan

`script -f <archivo.log>` es una **grabadora de terminal**: empieza a grabar todo lo que escribes y ves en pantalla hasta que escribes `exit`.

> **Errores frecuentes que debes evitar:**
> 1. **NO escribas la ruta del `.log` sola** sin `script -f` delante (dará `Permission denied`).
> 2. **NO escribas `exit` justo después de abrir `script -f`** sin haber realizado la prueba en medio (si no, el log quedará vacío).
> 3. **NO anides varios `script -f` a la vez:** abre uno, haz esa prueba, ciérralo con `exit`, y solo entonces abre el siguiente.

Sigue este orden exacto dentro de `pai5-attacker`:

#### A) Grabación 1 — Primera vulnerabilidad y acceso inicial no autorizado
```bash
script -f /workspace/evidencias/03_explotacion/hallazgo1.log
# 1. Realiza aquí tu prueba de la vulnerabilidad 1 contra 172.28.0.10
#    (consulta el flujo metodológico en PAI-5-Estudio_de_caso_v7.pdf y tus resultados de Fase 2).
# 2. Comprueba el acceso obtenido (id / whoami / hostname).
# 3. Al terminar esta prueba, cierra la grabación:
exit
```

#### B) Grabación 2 — Segunda vulnerabilidad distinta
```bash
script -f /workspace/evidencias/03_explotacion/hallazgo2.log
# 1. Realiza aquí tu prueba sobre una segunda vulnerabilidad distinta de 172.28.0.10.
# 2. Comprueba el resultado obtenido.
# 3. Al terminar esta prueba, cierra la grabación:
exit
```

#### C) Grabación 3 — Escalada de privilegios a `root` y alcance de post-explotación
```bash
script -f /workspace/evidencias/04_escalada_post/escalada_post.log
# 1. Desde una sesión sin privilegios, evalúa la debilidad local en espacio de usuario
#    (nota: en Docker el kernel es moderno, por lo que aplican configuraciones locales como SUID/permisos).
# 2. Verifica la elevación a root (id antes y después) y el alcance en el sistema
#    SIN volcar contraseñas en claro ni hashes reales.
# 3. Al terminar, cierra la grabación:
exit
```

#### D) Ficheros auxiliares y capturas visuales
- Si utilizas scripts o ficheros de configuración propios (por ejemplo `.rc`), guárdalos también en `/workspace/scripts/`.
- Guarda las capturas `.png` de tus pruebas en `/workspace/evidencias/capturas/` (o pide regenerarlas automáticamente desde los `.log` grabados).

> **REGLA CRÍTICA — CERO CREDENCIALES:**  
> Está prohibido entregar contraseñas por defecto, tokens o hashes reales sin censurar en logs, capturas (incluida cualquier captura web del navegador) o en el informe. Sustituye siempre cualquier dato sensible por `[REDACTED]`.

---

## 3. Normalizar Permisos, Auditar y Subir a GitHub

Al terminar las grabaciones y salir del contenedor (`exit` hasta tu terminal Linux local):

```bash
cd /home/thespace81/Documentos/SSII/PAI5/PAI5-ST3

# 1. Devolver la propiedad de los ficheros creados en Docker a tu usuario local
sudo chown -R $(id -u):$(id -g) evidencias/ scripts/

# 2. Auditoría obligatoria de cero credenciales (debe devolver exit 0)
python3 scripts/sanitize_check.py

# 3. Subir las nuevas evidencias a GitHub
git pull --rebase origin main
git add .
git commit -m "feat(pai5): añadir grabaciones y evidencias de Fases 3 y 4"
git push origin main
```

---

## 4. Cierre Final del Informe (v1.0) y Empaquetado (`PAI5-ST3.zip`)

1. Sustituir los bloques `[PENDIENTE: ...]` en las secciones **5** y **6** de `INFORME-PAI5-ST3.md` con las evidencias, capturas y pasos reproducibles de las pruebas realizadas (y actualizar el Control de Versiones a **1.0**).
2. Compilar el PDF oficial y comprobar que el cuerpo (apartados 1–8) no supera las **20 páginas**:
   ```bash
   python3 generate_pdf.py
   pdfinfo INFORME-PAI5-ST3.pdf
   ```
3. Detener el laboratorio aislado, pasar la auditoría final y crear el ZIP entregable:
   ```bash
   cd lab && docker compose down && cd ..
   python3 scripts/sanitize_check.py
   cd .. && zip -r PAI5-ST3.zip PAI5-ST3 -x "PAI5-ST3/.git/*" "PAI5-ST3/*__pycache__*" "PAI5-ST3/informe_temp.html"
   unzip -t PAI5-ST3.zip
   ```

---

## 5. Estructura del Repositorio

```text
PAI5-ST3/
├── .gitignore
├── README.md                    # Esta guía de continuación
├── INFORME-PAI5-ST3.md          # Informe técnico oficial (actualmente v0.8)
├── INFORME-PAI5-ST3.pdf         # PDF compilado (15 págs. totales / 10 cuerpo)
├── generate_pdf.py              # Compilador Markdown -> PDF (Brave/Chromium headless)
├── lab/
│   ├── Dockerfile.attacker      # Kali Linux Rolling + toolchain de auditoría
│   └── docker-compose.yml       # Red aislada internal:true (172.28.0.0/24)
├── scripts/
│   ├── 00_verify_lab.sh         # Fase 0: prueba de aislamiento y versiones exactas
│   ├── 01_recon.sh              # Fase 1: descubrimiento Nmap completo y banners
│   ├── 02_vuln_scan.sh          # Fase 2: NSE vuln, Nikto y SearchSploit
│   ├── generate_diagrams.py     # Generador de diagramas SVG
│   ├── render_terminal_captures.py # Generador de capturas PNG desde logs reales
│   ├── sanitize_check.py        # Auditoría automática de cero credenciales
│   └── rc/                      # Scripts/configuraciones reproducibles de pruebas
└── evidencias/
    ├── 00_entorno/              # Completa
    ├── 01_reconocimiento/       # Completa
    ├── 02_vulnerabilidades/     # Completa
    ├── 03_explotacion/          # Pendiente: hallazgo1.log, hallazgo2.log
    ├── 04_escalada_post/        # Pendiente: escalada_post.log
    ├── capturas/                # PNGs Fases 0-2 listos; añadir Fases 3-4
    └── diagramas/               # Diagramas SVG
```
