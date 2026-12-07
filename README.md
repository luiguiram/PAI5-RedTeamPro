# PAI 5: RedTeamPro — Evaluación de Seguridad Ofensiva (Security Team 3)

**Equipo:** Security Team 3 (Grupo 3) — INSEGUS Red Team  
**Integrantes:** Kleber Leonardo de Carvalho (`devleocarvalho`), Paula Benítez (`Paula-Benitez`), Luigui Juan Guillermo Ramos (`luiguiram`)  
**Asignatura:** Seguridad en Sistemas Informáticos y en Internet (Curso 2026/2027)  
**Centro:** E.T.S. Ingeniería Informática — Universidad de Sevilla  
**Repositorio Oficial:** [https://github.com/luiguiram/PAI5-RedTeamPro](https://github.com/luiguiram/PAI5-RedTeamPro)  
**Entregable Final:** `PAI5-ST3.zip` (Límite: miércoles 16 de diciembre de 2026 a las 23:59 h)

---

## 1. Estado del Proyecto: **Completado y Verificado (v1.0)**

| Fase | Estado | Evidencias y Artefactos Generados |
| :--- | :---: | :--- |
| **Fase 0 — Laboratorio Aislado** | **Completada** | `evidencias/00_entorno/*.log`, `evidencias/diagramas/lab_architecture.svg`, `capturas/01_entorno_aislamiento.png` |
| **Fase 1 — Reconocimiento** | **Completada** | `evidencias/01_reconocimiento/*` (25 puertos TCP abiertos), `capturas/02_reconocimiento_nmap.png` |
| **Fase 2 — Análisis de Vulnerabilidades** | **Completada** | `evidencias/02_vulnerabilidades/*` (NSE, Nikto, SearchSploit), `capturas/03_*`, `04_*`, `05_*` |
| **Fase 3 — Explotación (3 vulns)** | **Completada** | `evidencias/03_explotacion/hallazgo1.log` (`vsftpd 2.3.4`), `hallazgo2.log` (`Samba 3.0.20`), `capturas/06_*`, `07_*` |
| **Fase 4 — Escalada y Post-Explotación** | **Completada** | `evidencias/04_escalada_post/escalada_local.log`, `escalada_root.log` (`distccd` -> SUID `/usr/bin/nmap` -> `root`), `escalada_post.log` (redactado), `capturas/08_*`, `09_*` |
| **Fase 5 — Informe Final y ZIP** | **Completada (v1.0)** | `INFORME-PAI5-ST3.md`, `INFORME-PAI5-ST3.pdf` (**11 págs. de cuerpo** / 16 totales), `sanitize_check.py` (`exit 0`) y `PAI5-ST3.zip` |

---

## 2. Reproducibilidad del Entorno y Verificación

```bash
# 1. Levantar laboratorio aislado (red internal: true, 172.28.0.0/24)
cd lab && docker compose up -d --build && cd ..

# 2. Verificar aislamiento y herramientas (Fase 0) y escaneos (Fases 1-2)
docker exec pai5-attacker /workspace/scripts/00_verify_lab.sh
docker exec pai5-attacker /workspace/scripts/01_recon.sh
docker exec pai5-attacker /workspace/scripts/02_vuln_scan.sh

# 3. Regenerar capturas PNG, diagramas SVG e informe PDF oficial
python3 scripts/generate_diagrams.py
python3 scripts/render_terminal_captures.py
python3 generate_pdf.py

# 4. Auditar política de cero credenciales (obligatorio: exit 0)
python3 scripts/sanitize_check.py

# 5. Detener el laboratorio aislado
cd lab && docker compose down
```

---

## 3. Estructura Final del Entregable

```text
PAI5-ST3/
├── .gitignore
├── README.md
├── INFORME-PAI5-ST3.md                  # Informe técnico oficial (v1.0)
├── INFORME-PAI5-ST3.pdf                 # PDF compilado (11 págs. cuerpo / 16 totales)
├── generate_pdf.py                      # Compilador Markdown -> PDF (Brave/Chromium headless)
├── lab/
│   ├── Dockerfile.attacker              # Kali Linux Rolling + toolchain de auditoría
│   └── docker-compose.yml               # Red aislada internal:true (172.28.0.0/24)
├── scripts/
│   ├── 00_verify_lab.sh                 # Fase 0: prueba de aislamiento y versiones exactas
│   ├── 01_recon.sh                      # Fase 1: descubrimiento Nmap completo y banners
│   ├── 02_vuln_scan.sh                  # Fase 2: NSE vuln, Nikto y SearchSploit
│   ├── generate_diagrams.py             # Generador de diagramas SVG
│   ├── render_terminal_captures.py      # Generador de capturas PNG desde logs reales
│   └── sanitize_check.py                # Auditoría automática de cero credenciales
└── evidencias/
    ├── 00_entorno/                      # Registros de aislamiento Docker y versiones
    ├── 01_reconocimiento/               # Salidas Nmap (.nmap, .xml, .gnmap) y banners
    ├── 02_vulnerabilidades/             # Salidas Nmap NSE, Nikto y SearchSploit
    ├── 03_explotacion/                  # hallazgo1.log (vsftpd) y hallazgo2.log (Samba)
    ├── 04_escalada_post/                # escalada_local.log, escalada_root.log, escalada_post.log
    ├── capturas/                        # 9 capturas PNG limpias y censuradas
    └── diagramas/                       # lab_architecture.svg y attack_chain_mitre.svg
```
