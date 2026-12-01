#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
========================================================================================
GENERADOR DE INFORME PDF OFICIAL - PAI 5 (REDTEAMPRO)
Módulo: generate_pdf.py
Equipo: Security Team 3 (Grupo 3) - INSEGUS Red Team
Asignatura: Seguridad en Sistemas Informáticos y en Internet - PAI 5
Convocatoria: Curso Académico 2026 / 2027
Universidad de Sevilla - E.T.S. Ingeniería Informática
========================================================================================
"""

import os
import sys
import re
import shutil
import subprocess
from pathlib import Path
import markdown

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MD_PATH = os.path.join(BASE_DIR, "INFORME-PAI5-ST3.md")
PDF_PATH = os.path.join(BASE_DIR, "INFORME-PAI5-ST3.pdf")
HTML_TEMP = os.path.join(BASE_DIR, "informe_temp.html")


def find_chromium_browser():
    """Detecta un navegador compatible con Chromium (Brave, Chrome, Chromium o Edge)."""
    override = os.environ.get("PDF_BROWSER")
    if override and (shutil.which(override) or os.path.isfile(override)):
        return override

    for binary in ("brave", "brave-browser", "google-chrome", "chromium", "chromium-browser", "chrome", "msedge"):
        found = shutil.which(binary)
        if found:
            return found

    local_app_data = os.environ.get("LOCALAPPDATA", "")
    candidate_paths = [
        r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        os.path.join(local_app_data, r"Google\Chrome\Application\chrome.exe"),
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    ]
    for path in candidate_paths:
        if path and os.path.isfile(path):
            return path

    return None


def convert_markdown_to_pdf():
    if not os.path.exists(MD_PATH):
        print(f"[!] Error: No se encontró el archivo Markdown en {MD_PATH}")
        sys.exit(1)

    with open(MD_PATH, "r", encoding="utf-8") as f:
        text = f.read()

    def render_callout(css_class, title, raw_md):
        inner = markdown.markdown(raw_md.replace('> ', ''), extensions=["extra"])
        return f'<div class="callout {css_class}"><strong>{title}</strong>{inner}</div>\n'

    text = re.sub(
        r'> \[!IMPORTANT\]\n((?:> .*\n?)+)',
        lambda m: render_callout('callout-important', 'AVISO DE SEGURIDAD CRÍTICO:', m.group(1)),
        text
    )
    text = re.sub(
        r'> \[!NOTE\]\n((?:> .*\n?)+)',
        lambda m: render_callout('callout-note', 'NOTA TÉCNICA:', m.group(1)),
        text
    )
    text = re.sub(
        r'> \[!WARNING\]\n((?:> .*\n?)+)',
        lambda m: render_callout('callout-warning', 'ADVERTENCIA RED TEAM:', m.group(1)),
        text
    )
    text = re.sub(
        r'> \[!TIP\]\n((?:> .*\n?)+)',
        lambda m: render_callout('callout-tip', 'RECOMENDACIÓN DE MITIGACIÓN:', m.group(1)),
        text
    )

    body_html = markdown.markdown(text, extensions=["tables", "fenced_code", "extra", "sane_lists"])

    evidencias_uri = Path(BASE_DIR, "evidencias").as_uri()
    body_html = body_html.replace('src="evidencias/', f'src="{evidencias_uri}/')
    body_html = body_html.replace('src="./evidencias/', f'src="{evidencias_uri}/')

    html_content = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>INFORME-PAI5-ST3 - Auditoría de Seguridad Ofensiva RedTeamPro</title>
<style>
  @page {{
    size: A4;
    margin: 12mm 13mm 13mm 13mm;
    @bottom-right {{
      content: "Página " counter(page);
      font-size: 8pt;
      color: #64748b;
    }}
  }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
    color: #1e293b;
    line-height: 1.38;
    font-size: 8.8pt;
  }}
  h1 {{
    color: #7f1d1d;
    border-bottom: 2px solid #991b1b;
    padding-bottom: 4px;
    font-size: 15pt;
    margin-top: 10px;
    margin-bottom: 8px;
  }}
  h2 {{
    color: #991b1b;
    border-bottom: 1px solid #e2e8f0;
    padding-bottom: 2px;
    font-size: 11.8pt;
    margin-top: 12px;
    margin-bottom: 6px;
    page-break-after: avoid;
  }}
  h3 {{
    color: #1e293b;
    font-size: 10pt;
    margin-top: 9px;
    margin-bottom: 4px;
    page-break-after: avoid;
  }}
  p {{
    margin: 4px 0 6px 0;
    text-align: justify;
  }}
  ul, ol {{
    margin: 3px 0 6px 0;
    padding-left: 18px;
  }}
  li {{
    margin-bottom: 2px;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    margin: 6px 0 8px 0;
    font-size: 7.9pt;
    page-break-inside: avoid;
  }}
  th, td {{
    border: 1px solid #cbd5e1;
    padding: 4px 6px;
    text-align: left;
    vertical-align: top;
  }}
  th {{
    background-color: #991b1b;
    color: #ffffff;
    font-weight: 600;
  }}
  tr:nth-child(even) td {{
    background-color: #f8fafc;
  }}
  code {{
    font-family: 'JetBrains Mono', 'DejaVu Sans Mono', 'Liberation Mono', monospace;
    background-color: #f1f5f9;
    padding: 1px 3px;
    border-radius: 3px;
    font-size: 7.8pt;
    color: #0f172a;
  }}
  pre {{
    background-color: #f8fafc;
    border: 1px solid #cbd5e1;
    border-left: 3px solid #991b1b;
    border-radius: 4px;
    padding: 6px 8px;
    margin: 5px 0 7px 0;
    page-break-inside: avoid;
    break-inside: avoid;
    white-space: pre-wrap;
    overflow-wrap: break-word;
    word-break: normal;
  }}
  pre code {{
    background: none;
    padding: 0;
    color: #0f172a;
    font-size: 7.3pt;
  }}
  img {{
    display: block;
    max-width: 95%;
    max-height: 295px;
    object-fit: contain;
    height: auto;
    margin: 6px auto;
    border: 1px solid #cbd5e1;
    border-radius: 5px;
    page-break-inside: avoid;
    break-inside: avoid;
  }}
  .callout {{
    padding: 6px 10px;
    margin: 6px 0;
    border-radius: 4px;
    font-size: 8.3pt;
    page-break-inside: avoid;
    break-inside: avoid;
  }}
  .callout-important {{
    background-color: #fef2f2;
    border-left: 4px solid #dc2626;
    color: #7f1d1d;
  }}
  .callout-note {{
    background-color: #eff6ff;
    border-left: 4px solid #2563eb;
    color: #1e3a8a;
  }}
  .callout-warning {{
    background-color: #fffbeb;
    border-left: 4px solid #d97706;
    color: #78350f;
  }}
  .callout-tip {{
    background-color: #f0fdf4;
    border-left: 4px solid #16a34a;
    color: #14532d;
  }}
  blockquote {{
    border-left: 3px solid #94a3b8;
    margin: 4px 0;
    padding-left: 8px;
    color: #475569;
    font-style: italic;
  }}
  hr {{
    border: 0;
    border-top: 1px solid #cbd5e1;
    margin: 7px 0;
  }}
  .page-break {{
    page-break-before: always;
    break-before: page;
  }}
</style>
</head>
<body>
{body_html}
</body>
</html>"""

    browser = find_chromium_browser()
    if not browser:
        print("[!] Error: No se encontró un navegador compatible (Brave, Chrome, Chromium o Edge).")
        sys.exit(1)

    with open(HTML_TEMP, "w", encoding="utf-8") as f:
        f.write(html_content)

    print(f"[*] Compilando PDF mediante navegador headless ({os.path.basename(browser)})...")
    cmd = [
        browser,
        "--headless",
        "--disable-gpu",
        "--no-sandbox",
        "--no-pdf-header-footer",
        f"--print-to-pdf={PDF_PATH}",
        Path(HTML_TEMP).as_uri()
    ]
    try:
        subprocess.run(cmd, check=True)
    finally:
        if os.path.exists(HTML_TEMP):
            os.remove(HTML_TEMP)

    if os.path.exists(PDF_PATH):
        size_kb = os.path.getsize(PDF_PATH) / 1024
        pages = "?"
        try:
            pdfinfo = subprocess.check_output(["pdfinfo", PDF_PATH], text=True)
            pages_match = re.search(r"Pages:\s+(\d+)", pdfinfo)
            if pages_match:
                pages = pages_match.group(1)
        except Exception:
            pass
        print(f"[OK] Documento PDF oficial generado: {PDF_PATH}")
        print(f"     Páginas totales: {pages} (Límite cuerpo: máx. 20 páginas sin portada, índice, referencias ni anexos) | Tamaño: {size_kb:.1f} KB")


if __name__ == "__main__":
    convert_markdown_to_pdf()
