#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Renderizador de capturas PNG limpias de terminal a partir de los logs reales
generados en las Fases 0, 1 y 2 del laboratorio aislado (PAI 5 - ST3).
"""

import os
import re
from PIL import Image, ImageDraw, ImageFont

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EVID_DIR = os.path.join(BASE_DIR, "evidencias")
CAP_DIR = os.path.join(EVID_DIR, "capturas")

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def load_font(size: int = 15, bold: bool = False):
    candidates = [
        "/usr/share/fonts/TTF/DejaVuSansMono-Bold.ttf" if bold else "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
        "/usr/share/fonts/TTF/JetBrainsMonoNerdFontMono-Regular.ttf",
        "/usr/share/fonts/liberation/LiberationMono-Regular.ttf",
    ]
    for path in candidates:
        if os.path.isfile(path):
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def clean_lines(raw_text: str) -> list[str]:
    text = ANSI_RE.sub("", raw_text).replace("\r", "")
    return text.splitlines()


def line_color(line: str) -> tuple[int, int, int]:
    low = line.lower()
    if "vulnerable" in low or "cve-" in low or "backdoor" in low:
        return (248, 113, 113)  # rojo claro
    if "[ok]" in low or "open " in low or "0% packet loss" in low:
        return (74, 222, 128)   # verde
    if line.startswith("===") or line.startswith("---") or line.startswith("$ ") or line.startswith("# "):
        return (96, 165, 250)   # azul
    if "cwe-" in low or "missing" in low or "outdated" in low:
        return (251, 191, 36)   # ambar
    return (226, 232, 240)      # gris claro


def render_terminal_png(title: str, lines: list[str], out_name: str, width: int = 1120):
    os.makedirs(CAP_DIR, exist_ok=True)
    font = load_font(14, bold=False)
    font_title = load_font(14, bold=True)

    pad_x = 20
    header_h = 38
    line_h = 20
    max_chars = 122

    wrapped: list[str] = []
    for ln in lines:
        if not ln:
            wrapped.append("")
            continue
        while len(ln) > max_chars:
            wrapped.append(ln[:max_chars])
            ln = "  " + ln[max_chars:]
        wrapped.append(ln)

    height = header_h + 18 + len(wrapped) * line_h + 16
    img = Image.new("RGB", (width, height), (15, 23, 42))
    draw = ImageDraw.Draw(img)

    # Barra superior tipo ventana de terminal
    draw.rectangle([(0, 0), (width, header_h)], fill=(30, 41, 59))
    draw.line([(0, header_h), (width, header_h)], fill=(51, 65, 85), width=1)
    for idx, col in enumerate(((239, 68, 68), (245, 158, 11), (34, 197, 94))):
        cx = 18 + idx * 20
        draw.ellipse([(cx - 6, 13), (cx + 6, 25)], fill=col)

    draw.text((88, 10), title, font=font_title, fill=(241, 245, 249))

    y = header_h + 14
    for ln in wrapped:
        draw.text((pad_x, y), ln, font=font, fill=line_color(ln))
        y += line_h

    out_path = os.path.join(CAP_DIR, out_name)
    img.save(out_path, "PNG")
    print(f"[OK] Captura generada: {out_path} ({width}x{height})")


def read_log(rel_path: str) -> list[str]:
    full = os.path.join(EVID_DIR, rel_path)
    with open(full, "r", encoding="utf-8", errors="replace") as f:
        return clean_lines(f.read())


def main():
    # 1. Entorno y aislamiento de red
    iso_lines = read_log("00_entorno/02_network_isolation.log")
    docker_lines = read_log("00_entorno/01_docker_lab.log")[:4]
    cap1 = [
        "$ cd lab && docker compose ps",
        *docker_lines,
        "",
        "$ docker exec pai5-attacker /workspace/scripts/00_verify_lab.sh",
        *iso_lines[14:],
    ]
    render_terminal_png(
        "pai5-attacker (172.28.0.20) — Fase 0: Aislamiento de Red (internal: true)",
        cap1,
        "01_entorno_aislamiento.png",
    )

    # 2. Reconocimiento Nmap completo
    nmap_lines = read_log("01_reconocimiento/02_nmap_full.log")
    cap2 = ["$ nmap -p- -sS -sV -sC -O -T4 --reason 172.28.0.10 -oA nmap_full"]
    for ln in nmap_lines:
        if (
            ln.startswith("Nmap scan report")
            or ln.startswith("Host is up")
            or ln.startswith("Not shown")
            or ln.startswith("PORT")
            or re.match(r"^\d+/tcp\s+open", ln)
            or ln.startswith("|_http-server-header")
            or ln.startswith("|_http-title")
            or ln.startswith("|_ftp-anon")
            or ln.startswith("Network Distance")
            or ln.startswith("Service Info")
            or ln.startswith("Nmap done")
        ):
            cap2.append(ln)
    render_terminal_png(
        "pai5-attacker (172.28.0.20) — Fase 1: Escaneo Completo TCP y Versiones (Nmap 7.991)",
        cap2,
        "02_reconocimiento_nmap.png",
    )

    # 3. Análisis de vulnerabilidades Nmap NSE
    vuln_lines = read_log("02_vulnerabilidades/01_nmap_vuln.log")
    cap3 = ["$ nmap -sV --script vuln -p 21,22,...,8180 172.28.0.10"]
    keep_prefixes = (
        "21/tcp", "25/tcp", "1099/tcp", "3632/tcp", "5432/tcp", "6667/tcp", "8180/tcp",
        "| ftp-vsftpd", "|   VULNERABLE", "|     State:", "|     IDs:", "|   distcc",
        "| distcc-cve2004", "| rmi-vuln", "| ssl-poodle", "| ssl-ccs", "|   Transport Layer",
        "|_irc-unrealircd", "| http-slowloris", "# Nmap done", "|     uid="
    )
    for ln in vuln_lines:
        if any(ln.startswith(p) for p in keep_prefixes):
            cap3.append(ln)
    render_terminal_png(
        "pai5-attacker (172.28.0.20) — Fase 2: Detección Automatizada de Vulnerabilidades (NSE)",
        cap3,
        "03_analisis_vuln_nse.png",
    )

    # 4. Análisis Web Nikto
    nikto_lines = read_log("02_vulnerabilidades/02_nikto_http.txt")
    cap4 = ["$ nikto -h http://172.28.0.10/ -Tuning 123456789abc", *nikto_lines[:34]]
    render_terminal_png(
        "pai5-attacker (172.28.0.20) — Fase 2: Auditoría HTTP/Web (Nikto 2.6.1)",
        cap4,
        "04_analisis_web_nikto.png",
    )

    # 5. Correlación SearchSploit
    ss_lines = read_log("02_vulnerabilidades/03_searchsploit.log")
    cap5 = ["$ searchsploit <servicio versión>", *ss_lines[:46]]
    render_terminal_png(
        "pai5-attacker (172.28.0.20) — Fase 2: Correlación con Exploit-DB (SearchSploit)",
        cap5,
        "05_catalogo_searchsploit.png",
    )


if __name__ == "__main__":
    main()
