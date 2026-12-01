#!/bin/bash
# ==============================================================================
# PAI 5 (RedTeamPro) - Fase 2: Análisis de Vulnerabilidades
# Ejecutado desde el contenedor atacante pai5-attacker (172.28.0.20)
# Objetivo único autorizado: 172.28.0.10 (pai5-target)
# ==============================================================================
set -euo pipefail

TARGET="172.28.0.10"
OUT="/workspace/evidencias/02_vulnerabilidades"
mkdir -p "$OUT"

echo "=== [1] Escaneo de vulnerabilidades Nmap NSE (--script vuln) ==="
nmap -sV --script vuln -p 21,22,23,25,80,111,139,445,512,513,514,1099,1524,2049,2121,3306,3632,5432,5900,6667,8009,8180 \
  "$TARGET" -oN "$OUT/01_nmap_vuln.log" -oX "$OUT/nmap_vuln.xml" | tee "$OUT/01_nmap_vuln_stdout.log"

echo ""
echo "=== [2] Escaneo de aplicaciones web con Nikto (80/tcp) ==="
nikto -h "http://$TARGET/" -Tuning 123456789abc -maxtime 120s -output "$OUT/02_nikto_http.txt" 2>&1 | tee "$OUT/02_nikto_stdout.log" || true

echo ""
echo "=== [3] Búsqueda de exploits conocidos con SearchSploit ==="
{
  echo "--- SearchSploit: vsftpd 2.3.4 ---"
  searchsploit "vsftpd 2.3.4"
  echo ""
  echo "--- SearchSploit: distcc ---"
  searchsploit "distcc"
  echo ""
  echo "--- SearchSploit: Samba 3.0.20 ---"
  searchsploit "Samba 3.0.20"
  echo ""
  echo "--- SearchSploit: PHP 5.2 CGI ---"
  searchsploit "PHP CGI Argument Injection"
  echo ""
  echo "--- SearchSploit: UnrealIRCd 3.2.8.1 ---"
  searchsploit "UnrealIRCd 3.2.8.1"
  echo ""
  echo "--- SearchSploit: Apache Tomcat ---"
  searchsploit "Apache Tomcat" | head -n 20
} | tee "$OUT/03_searchsploit.log"

echo "[OK] Análisis de vulnerabilidades completado en $OUT"
