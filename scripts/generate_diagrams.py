#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Generador de diagramas SVG de alta calidad para el informe PAI 5 (RedTeamPro).
Produce:
  - evidencias/diagramas/lab_architecture.svg
  - evidencias/diagramas/attack_chain_mitre.svg
"""

import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(BASE_DIR, "evidencias", "diagramas")


LAB_ARCH_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 460" width="960" height="460" font-family="DejaVu Sans, Arial, sans-serif">
  <defs>
    <marker id="arrow" markerWidth="10" markerHeight="10" refX="8" refY="3" orient="auto">
      <path d="M0,0 L0,6 L9,3 z" fill="#991b1b"/>
    </marker>
    <marker id="arrow-blue" markerWidth="10" markerHeight="10" refX="8" refY="3" orient="auto">
      <path d="M0,0 L0,6 L9,3 z" fill="#1d4ed8"/>
    </marker>
  </defs>

  <rect width="960" height="460" fill="#ffffff"/>
  <text x="480" y="30" text-anchor="middle" font-size="16" font-weight="bold" fill="#0f172a">Arquitectura del Laboratorio Aislado Red Team (Docker Compose — PAI 5)</text>
  <text x="480" y="50" text-anchor="middle" font-size="11.5" fill="#475569">Red puente privada con parámetro internal: true — Sin enrutamiento hacia Internet ni hacia la LAN del anfitrión</text>

  <!-- Host boundary -->
  <rect x="24" y="68" width="912" height="368" rx="10" fill="#f8fafc" stroke="#94a3b8" stroke-width="2" stroke-dasharray="6,4"/>
  <text x="42" y="90" font-size="12" font-weight="bold" fill="#334155">Máquina Anfitrión (Linux x86_64 — Docker Engine)</text>

  <!-- Internet blocked box -->
  <rect x="690" y="80" width="228" height="58" rx="8" fill="#fef2f2" stroke="#dc2626" stroke-width="1.8"/>
  <text x="804" y="103" text-anchor="middle" font-size="11.5" font-weight="bold" fill="#991b1b">Internet / LAN Externa</text>
  <text x="804" y="122" text-anchor="middle" font-size="10.5" fill="#b91c1c">BLOQUEADO (internal: true)</text>

  <!-- Isolated Network Zone -->
  <rect x="44" y="148" width="872" height="270" rx="10" fill="#eff6ff" stroke="#2563eb" stroke-width="2"/>
  <text x="64" y="172" font-size="12.5" font-weight="bold" fill="#1e3a8a">Red Privada Aislada: redteam_isolated_net (172.28.0.0/24 | Internal: true | Gateway: 172.28.0.1)</text>

  <!-- Attacker Container -->
  <rect x="74" y="196" width="320" height="196" rx="8" fill="#ffffff" stroke="#991b1b" stroke-width="2.2"/>
  <rect x="74" y="196" width="320" height="34" rx="8" fill="#991b1b"/>
  <text x="234" y="218" text-anchor="middle" font-size="12.5" font-weight="bold" fill="#ffffff">ATACK-VM: pai5-attacker</text>
  <text x="90" y="250" font-size="11" font-weight="bold" fill="#0f172a">Imagen: kalilinux/kali-rolling (Kali Linux)</text>
  <text x="90" y="270" font-size="10.5" fill="#334155">IP Estática: 172.28.0.20 / 24</text>
  <text x="90" y="290" font-size="10.5" fill="#334155">Herramientas: Nmap, Metasploit, SearchSploit,</text>
  <text x="90" y="306" font-size="10.5" fill="#334155">Nikto, Hydra, Curl, Netcat, FTP, SMBClient</text>
  <text x="90" y="328" font-size="10" fill="#475569">Volúmenes montados (reproducibilidad):</text>
  <text x="90" y="344" font-size="9.8" font-family="DejaVu Sans Mono, monospace" fill="#1e293b">  ./scripts    -&gt; /workspace/scripts</text>
  <text x="90" y="360" font-size="9.8" font-family="DejaVu Sans Mono, monospace" fill="#1e293b">  ./evidencias -&gt; /workspace/evidencias</text>
  <text x="90" y="380" font-size="10" font-weight="bold" fill="#991b1b">Rol: Red Team (Caja Negra / Sin credenciales)</text>

  <!-- Attack Arrows -->
  <line x1="398" y1="262" x2="558" y2="262" stroke="#991b1b" stroke-width="2.5" marker-end="url(#arrow)"/>
  <text x="478" y="252" text-anchor="middle" font-size="10.5" font-weight="bold" fill="#991b1b">Reconocimiento &amp; Exploit</text>

  <line x1="564" y1="322" x2="404" y2="322" stroke="#1d4ed8" stroke-width="2.2" stroke-dasharray="5,3" marker-end="url(#arrow-blue)"/>
  <text x="484" y="340" text-anchor="middle" font-size="10" font-weight="bold" fill="#1d4ed8">Reverse / Bind Shell (TCP)</text>

  <!-- Target Container -->
  <rect x="566" y="196" width="322" height="196" rx="8" fill="#ffffff" stroke="#0f766e" stroke-width="2.2"/>
  <rect x="566" y="196" width="322" height="34" rx="8" fill="#0f766e"/>
  <text x="727" y="218" text-anchor="middle" font-size="12.5" font-weight="bold" fill="#ffffff">TARGET-VM: pai5-target</text>
  <text x="582" y="250" font-size="11" font-weight="bold" fill="#0f172a">Imagen: tleemcjr/metasploitable2 (Ubuntu 8.04)</text>
  <text x="582" y="270" font-size="10.5" fill="#334155">IP Estática: 172.28.0.10 / 24</text>
  <text x="582" y="290" font-size="10.5" fill="#334155">Superficie expuesta (red interna):</text>
  <text x="582" y="308" font-size="10" font-family="DejaVu Sans Mono, monospace" fill="#1e293b">  21/tcp FTP     80/tcp HTTP    139/445 SMB</text>
  <text x="582" y="324" font-size="10" font-family="DejaVu Sans Mono, monospace" fill="#1e293b">  22/tcp SSH     3632/tcp distcc 3306 MySQL</text>
  <text x="582" y="340" font-size="10" font-family="DejaVu Sans Mono, monospace" fill="#1e293b">  5432 PostgreSQL 8180 Tomcat    6667 UnrealIRCd</text>
  <text x="582" y="362" font-size="10" fill="#475569">Puertos NO publicados al anfitrión (ports: [])</text>
  <text x="582" y="380" font-size="10" font-weight="bold" fill="#0f766e">Rol: Sistema Objetivo (Organización Pública)</text>

  <!-- Blocked arrow to Internet -->
  <line x1="234" y1="196" x2="684" y2="115" stroke="#dc2626" stroke-width="1.8" stroke-dasharray="4,4"/>
  <circle cx="460" cy="155" r="11" fill="#dc2626"/>
  <text x="460" y="159" text-anchor="middle" font-size="12" font-weight="bold" fill="#ffffff">X</text>
</svg>
"""


ATTACK_CHAIN_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 980 420" width="980" height="420" font-family="DejaVu Sans, Arial, sans-serif">
  <defs>
    <marker id="arr" markerWidth="9" markerHeight="9" refX="8" refY="3" orient="auto">
      <path d="M0,0 L0,6 L8,3 z" fill="#475569"/>
    </marker>
    <marker id="arr-red" markerWidth="9" markerHeight="9" refX="8" refY="3" orient="auto">
      <path d="M0,0 L0,6 L8,3 z" fill="#991b1b"/>
    </marker>
  </defs>

  <rect width="980" height="420" fill="#ffffff"/>
  <text x="490" y="28" text-anchor="middle" font-size="15.5" font-weight="bold" fill="#0f172a">Cadena de Ataque End-to-End (NIST SP 800-115 + MITRE ATT&amp;CK)</text>
  <text x="490" y="47" text-anchor="middle" font-size="11" fill="#475569">Trazabilidad completa desde descubrimiento en caja negra hasta escalada de privilegios a root</text>

  <!-- Phase 1 -->
  <rect x="20" y="70" width="175" height="250" rx="8" fill="#f8fafc" stroke="#1e40af" stroke-width="2"/>
  <rect x="20" y="70" width="175" height="36" rx="8" fill="#1e40af"/>
  <text x="107" y="93" text-anchor="middle" font-size="11.5" font-weight="bold" fill="#ffffff">1. Reconocimiento</text>
  <text x="32" y="125" font-size="10" font-weight="bold" fill="#1e3a8a">NIST 800-115: Discovery</text>
  <text x="32" y="145" font-size="9.5" fill="#334155">• Nmap -p- -sV -sC -O</text>
  <text x="32" y="161" font-size="9.5" fill="#334155">• Banner grabbing (FTP/HTTP)</text>
  <text x="32" y="177" font-size="9.5" fill="#334155">• Enumeración SMB / RPC</text>
  <rect x="30" y="198" width="155" height="44" rx="5" fill="#dbeafe"/>
  <text x="107" y="216" text-anchor="middle" font-size="9.5" font-weight="bold" fill="#1e3a8a">MITRE ATT&amp;CK</text>
  <text x="107" y="232" text-anchor="middle" font-size="9.5" font-family="DejaVu Sans Mono, monospace" fill="#1e40af">TA0043 · T1595.002</text>
  <text x="107" y="270" text-anchor="middle" font-size="9.5" fill="#475569">Active Scanning:</text>
  <text x="107" y="284" text-anchor="middle" font-size="9.5" fill="#475569">Vulnerability Scanning</text>
  <text x="107" y="305" text-anchor="middle" font-size="9.5" font-family="DejaVu Sans Mono, monospace" fill="#1e40af">T1046 Network Discovery</text>

  <line x1="195" y1="195" x2="213" y2="195" stroke="#475569" stroke-width="2" marker-end="url(#arr)"/>

  <!-- Phase 2 -->
  <rect x="215" y="70" width="175" height="250" rx="8" fill="#f8fafc" stroke="#0f766e" stroke-width="2"/>
  <rect x="215" y="70" width="175" height="36" rx="8" fill="#0f766e"/>
  <text x="302" y="93" text-anchor="middle" font-size="11.5" font-weight="bold" fill="#ffffff">2. Análisis Vulns</text>
  <text x="227" y="125" font-size="10" font-weight="bold" fill="#134e4a">Correlación CVE / CVSS</text>
  <text x="227" y="145" font-size="9.5" fill="#334155">• Nmap NSE --script vuln</text>
  <text x="227" y="161" font-size="9.5" fill="#334155">• Nikto web scanner</text>
  <text x="227" y="177" font-size="9.5" fill="#334155">• SearchSploit / NVD</text>
  <rect x="225" y="198" width="155" height="44" rx="5" fill="#ccfbf1"/>
  <text x="302" y="216" text-anchor="middle" font-size="9.5" font-weight="bold" fill="#134e4a">MITRE ATT&amp;CK</text>
  <text x="302" y="232" text-anchor="middle" font-size="9.5" font-family="DejaVu Sans Mono, monospace" fill="#0f766e">T1592 · T1595.002</text>
  <text x="302" y="268" text-anchor="middle" font-size="9.5" fill="#475569">4 Vectores Priorizados:</text>
  <text x="302" y="284" text-anchor="middle" font-size="9" fill="#334155">DistCC · Samba · vsftpd · PHP</text>
  <text x="302" y="302" text-anchor="middle" font-size="9" fill="#334155">CWE / CVSS v2 &amp; v3 / KEV</text>

  <line x1="390" y1="195" x2="408" y2="195" stroke="#991b1b" stroke-width="2" marker-end="url(#arr-red)"/>

  <!-- Phase 3 -->
  <rect x="410" y="70" width="175" height="250" rx="8" fill="#fef2f2" stroke="#991b1b" stroke-width="2"/>
  <rect x="410" y="70" width="175" height="36" rx="8" fill="#991b1b"/>
  <text x="497" y="93" text-anchor="middle" font-size="11.5" font-weight="bold" fill="#ffffff">3. Acceso Inicial</text>
  <text x="422" y="125" font-size="10" font-weight="bold" fill="#7f1d1d">Explotación Remota (RCE)</text>
  <text x="422" y="145" font-size="9.5" fill="#334155">• V1: DistCC (CVE-2004-2687)</text>
  <text x="422" y="161" font-size="9.5" fill="#7f1d1d" font-weight="bold">  -&gt; Shell uid=1(daemon)</text>
  <text x="422" y="177" font-size="9.5" fill="#334155">• V3/V4: Samba &amp; vsftpd/PHP</text>
  <rect x="420" y="198" width="155" height="44" rx="5" fill="#fee2e2"/>
  <text x="497" y="216" text-anchor="middle" font-size="9.5" font-weight="bold" fill="#7f1d1d">MITRE ATT&amp;CK</text>
  <text x="497" y="232" text-anchor="middle" font-size="9.5" font-family="DejaVu Sans Mono, monospace" fill="#991b1b">TA0001 · T1190 / T1210</text>
  <text x="497" y="268" text-anchor="middle" font-size="9.5" fill="#475569">Ejecución de comandos</text>
  <text x="497" y="284" text-anchor="middle" font-size="9.5" font-family="DejaVu Sans Mono, monospace" fill="#991b1b">TA0002 · T1059.004</text>
  <text x="497" y="302" text-anchor="middle" font-size="9" fill="#475569">Unix Shell sin credenciales</text>

  <line x1="585" y1="195" x2="603" y2="195" stroke="#991b1b" stroke-width="2" marker-end="url(#arr-red)"/>

  <!-- Phase 4 -->
  <rect x="605" y="70" width="175" height="250" rx="8" fill="#fffbeb" stroke="#b45309" stroke-width="2"/>
  <rect x="605" y="70" width="175" height="36" rx="8" fill="#b45309"/>
  <text x="692" y="93" text-anchor="middle" font-size="11.5" font-weight="bold" fill="#ffffff">4. Escalada Privilegios</text>
  <text x="617" y="125" font-size="10" font-weight="bold" fill="#78350f">daemon (uid=1) -&gt; root (0)</text>
  <text x="617" y="145" font-size="9.5" fill="#334155">• Enumeración SUID (-perm -4000)</text>
  <text x="617" y="161" font-size="9.5" fill="#334155">• Abuso de binario SUID</text>
  <text x="617" y="177" font-size="9.5" fill="#78350f" font-weight="bold">  -&gt; Shell euid=0(root)</text>
  <rect x="615" y="198" width="155" height="44" rx="5" fill="#fef3c7"/>
  <text x="692" y="216" text-anchor="middle" font-size="9.5" font-weight="bold" fill="#78350f">MITRE ATT&amp;CK</text>
  <text x="692" y="232" text-anchor="middle" font-size="9.5" font-family="DejaVu Sans Mono, monospace" fill="#b45309">TA0004 · T1548.001</text>
  <text x="692" y="268" text-anchor="middle" font-size="9.5" fill="#475569">Abuse Elevation Control:</text>
  <text x="692" y="284" text-anchor="middle" font-size="9.5" fill="#475569">Setuid and Setgid</text>
  <text x="692" y="302" text-anchor="middle" font-size="9" font-family="DejaVu Sans Mono, monospace" fill="#b45309">CWE-250 / CWE-732</text>

  <line x1="780" y1="195" x2="798" y2="195" stroke="#475569" stroke-width="2" marker-end="url(#arr)"/>

  <!-- Phase 5 -->
  <rect x="800" y="70" width="160" height="250" rx="8" fill="#f8fafc" stroke="#334155" stroke-width="2"/>
  <rect x="800" y="70" width="160" height="36" rx="8" fill="#334155"/>
  <text x="880" y="93" text-anchor="middle" font-size="11.5" font-weight="bold" fill="#ffffff">5. Post-Explotación</text>
  <text x="812" y="125" font-size="10" font-weight="bold" fill="#0f172a">Evaluación de Alcance</text>
  <text x="812" y="145" font-size="9.5" fill="#334155">• Control total del host</text>
  <text x="812" y="161" font-size="9.5" fill="#334155">• Acceso a ficheros críticos</text>
  <text x="812" y="177" font-size="9.5" fill="#334155">• Evidencias redactadas</text>
  <rect x="810" y="198" width="140" height="44" rx="5" fill="#e2e8f0"/>
  <text x="880" y="216" text-anchor="middle" font-size="9.5" font-weight="bold" fill="#0f172a">MITRE ATT&amp;CK</text>
  <text x="880" y="232" text-anchor="middle" font-size="9.5" font-family="DejaVu Sans Mono, monospace" fill="#334155">TA0007 · T1082 / T1083</text>
  <text x="880" y="268" text-anchor="middle" font-size="9.5" fill="#475569">T1005 Local Data</text>
  <text x="880" y="284" text-anchor="middle" font-size="9.5" fill="#475569">(Sanitizado / Redactado)</text>
  <text x="880" y="302" text-anchor="middle" font-size="9" font-weight="bold" fill="#166534">Informe + Mitigación</text>

  <!-- Footer bar -->
  <rect x="20" y="340" width="940" height="60" rx="8" fill="#f1f5f9" stroke="#cbd5e1" stroke-width="1.5"/>
  <text x="490" y="364" text-anchor="middle" font-size="11" font-weight="bold" fill="#0f172a">NIST SP 800-115: Planificación (Entorno Aislado) -&gt; Ejecución (Descubrimiento + Ataque) -&gt; Post-Ejecución (Informe y Remediación)</text>
  <text x="490" y="384" text-anchor="middle" font-size="10" fill="#475569">Todas las pruebas ejecutadas sin credenciales previas sobre el laboratorio privado 172.28.0.0/24 con cero salidas a red externa.</text>
</svg>
"""


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    arch_path = os.path.join(OUT_DIR, "lab_architecture.svg")
    chain_path = os.path.join(OUT_DIR, "attack_chain_mitre.svg")

    with open(arch_path, "w", encoding="utf-8") as f:
        f.write(LAB_ARCH_SVG)
    with open(chain_path, "w", encoding="utf-8") as f:
        f.write(ATTACK_CHAIN_SVG)

    print(f"[OK] Diagramas SVG generados en {OUT_DIR}")


if __name__ == "__main__":
    main()
