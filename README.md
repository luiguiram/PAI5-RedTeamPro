# PAI 5: RedTeamPro — Evaluación de Seguridad de la Información (NIST SP 800-115 & MITRE ATT&CK)

**Equipo:** Security Team 3 (Grupo 3) — INSEGUS Red Team  
**Integrantes:** Kleber Leonardo de Carvalho, Paula Benítez, Luigui Juan Guillermo Ramos  
**Asignatura:** Seguridad en Sistemas Informáticos y en Internet (Curso 2026/2027)  
**Centro:** E.T.S. Ingeniería Informática — Universidad de Sevilla  
**Repositorio Oficial:** [https://github.com/luiguiram/PAI5-RedTeamPro](https://github.com/luiguiram/PAI5-RedTeamPro)

---

## 1. Descripción del Entorno y Estructura del Proyecto

Este repositorio recoge el laboratorio aislado, la automatización documental y las evidencias de la auditoría de seguridad ofensiva (**PAI 5 — RedTeamPro**) siguiendo la metodología **NIST SP 800-115** y el marco **MITRE ATT&CK**.

```text
PAI5-ST3/
├── lab/
│   ├── Dockerfile.attacker      # Imagen Kali Linux con herramientas de auditoría
│   └── docker-compose.yml       # Red aislada internal:true (172.28.0.0/24)
├── scripts/
│   ├── 00_verify_lab.sh         # Verificación de aislamiento y versiones exactas
│   ├── 01_recon.sh              # Descubrimiento, escaneo Nmap completo y banners
│   ├── 02_vuln_scan.sh          # Escaneo NSE, Nikto y consulta SearchSploit
│   ├── generate_diagrams.py     # Generador de diagramas SVG de arquitectura y cadena
│   └── sanitize_check.py        # Auditoría automática de cero credenciales
├── evidencias/
│   ├── 00_entorno/              # Pruebas de red internal:true y versiones de herramientas
│   ├── 01_reconocimiento/       # Salidas Nmap (.nmap, .xml, .gnmap) y banners
│   ├── 02_vulnerabilidades/     # Evidencias de análisis de vulnerabilidades
│   ├── 03_explotacion/          # Evidencias de explotación (a completar por el equipo)
│   ├── 04_escalada_post/        # Evidencias de escalada y post-explotación
│   ├── capturas/                # Capturas PNG para el informe técnico
│   └── diagramas/               # Diagramas vectoriales SVG
└── generate_pdf.py              # Compilador oficial Markdown -> PDF (máx. 20 págs. cuerpo)
```

---

## 2. Estado Actual del Proyecto

- [x] **Fase 0 — Laboratorio Aislado:** Desplegado mediante Docker Compose (`redteam_isolated_net` con `internal: true`, `pai5-attacker` en `172.28.0.20` y `pai5-target` en `172.28.0.10`). Aislamiento externo verificado.
- [x] **Fase 1 — Reconocimiento:** Escaneo completo de puertos TCP (`-p- -sV -sC -O`) e inspección de banners documentados en `evidencias/01_reconocimiento/`.
- [ ] **Fases 2–4 — Validación en Laboratorio:** Análisis de vulnerabilidades, pruebas de concepto reproducibles y escalada de privilegios en el entorno aislado local.
- [ ] **Fase 5 — Informe Final y Empaquetado:** Redacción de `INFORME-PAI5-ST3.md`, compilación de `INFORME-PAI5-ST3.pdf`, auditoría de cero credenciales (`scripts/sanitize_check.py`) y generación de `PAI5-ST3.zip`.

---

## 3. Uso Rápido del Laboratorio Aislado

```bash
# Levantar los contenedores en red privada sin acceso a Internet
cd lab && docker compose up -d

# Entrar en el contenedor atacante (172.28.0.20)
docker exec -it pai5-attacker bash

# Auditar que no existan credenciales ni hashes sin redactar antes de hacer commit
python3 scripts/sanitize_check.py

# Detener y eliminar el laboratorio al finalizar
cd lab && docker compose down
```
