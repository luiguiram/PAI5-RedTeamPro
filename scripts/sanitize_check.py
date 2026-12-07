#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Auditoría automática de cero credenciales y hashes sin censurar en PAI5-ST3.
Verifica que ningún fichero del entregable contenga contraseñas en claro,
hashes de /etc/shadow sin redactar o claves privadas.
"""

import os
import re
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

TEXT_EXTENSIONS = {
    ".md", ".txt", ".log", ".sh", ".rc", ".py", ".yml", ".yaml",
    ".nmap", ".xml", ".gnmap", ".svg", ".json", ".conf", ""
}

PATTERNS = [
    ("Unix shadow hash ($1$/$5$/$6$/$y$)", re.compile(r"\$(?:1|5|6|2a|2b|y)\$[A-Za-z0-9./$]{8,}")),
    ("Shadow entry with hash", re.compile(r"^[a-z_][a-z0-9_-]*:\$[1256y]\$[^:\s]+:", re.MULTILINE)),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Known Metasploitable password string", re.compile(r"\bmsfadmin\s*[:=/]\s*msfadmin\b", re.IGNORECASE)),
    ("SSH/FTP hardcoded password assignment", re.compile(r"(?:password|passwd|PASS)\s*[:=]\s*['\"]?(?!\[REDACTED\]|<REDACTED>|x\b|\*\b)[A-Za-z0-9!@#$%^&*_-]{3,}['\"]?", re.IGNORECASE)),
]

SKIP_DIRS = {".git", "__pycache__"}
SKIP_FILES = {"sanitize_check.py", "INFORME-PAI5-ST3.pdf"}


def should_scan(path: str) -> bool:
    name = os.path.basename(path)
    if name in SKIP_FILES:
        return False
    _, ext = os.path.splitext(name)
    return ext.lower() in TEXT_EXTENSIONS


def main() -> int:
    findings = []
    scanned = 0

    for root, dirs, files in os.walk(BASE_DIR):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in sorted(files):
            fpath = os.path.join(root, fname)
            if not should_scan(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
            except OSError:
                continue

            scanned += 1
            rel_path = os.path.relpath(fpath, BASE_DIR)
            for label, regex in PATTERNS:
                for match in regex.finditer(content):
                    line_no = content[:match.start()].count("\n") + 1
                    snippet = match.group(0)[:60]
                    # Ignorar falsos positivos benignos de comentarios o banderas CLI
                    if "set_password" in snippet.lower() or "password_auth" in snippet.lower():
                        continue
                    findings.append((rel_path, line_no, label, snippet))

    print(f"[*] Ficheros auditados: {scanned}")
    if findings:
        print(f"[!] ALERTA: Se detectaron {len(findings)} posibles exposiciones:")
        for rel, ln, lbl, snip in findings:
            print(f"    - {rel}:{ln} [{lbl}] -> {snip!r}")
        return 1

    print("[OK] Auditoría de cero credenciales superada (0 coincidencias).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
