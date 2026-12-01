#!/bin/bash
# ==============================================================================
# PAI 5 (RedTeamPro) - Fase 0: Verificación de Aislamiento y Versiones
# Ejecutado dentro del contenedor atacante pai5-attacker (172.28.0.20)
# ==============================================================================
set -euo pipefail

OUT="/workspace/evidencias/00_entorno"
mkdir -p "$OUT"

{
  echo "=== [1] Identidad del Sistema Atacante ==="
  cat /etc/os-release
  uname -a
  echo ""

  echo "=== [2] Configuración de Red e Interfaces ==="
  ip addr show
  echo ""
  ip route show
  echo ""

  echo "=== [3] Prueba de Aislamiento Externo (Internet BLOQUEADO) ==="
  echo "\$ ping -c 2 -W 2 8.8.8.8"
  ping -c 2 -W 2 8.8.8.8 2>&1 || echo "[OK] Salida ICMP externa bloqueada (red internal: true)"
  echo ""
  echo "\$ curl -I -m 3 https://www.google.com"
  curl -I -m 3 https://www.google.com 2>&1 || echo "[OK] Salida HTTP/HTTPS externa bloqueada"
  echo ""

  echo "=== [4] Conectividad Interna con el Objetivo (172.28.0.10) ==="
  echo "\$ ping -c 3 172.28.0.10"
  ping -c 3 172.28.0.10
} | tee "$OUT/02_network_isolation.log"

{
  echo "=== Versiones Exactas de Herramientas en pai5-attacker ==="
  echo "--- Nmap ---"
  nmap --version | head -n 3
  echo ""
  echo "--- Metasploit Framework ---"
  msfconsole --version
  echo ""
  echo "--- Nikto ---"
  nikto -Version 2>&1 | head -n 5 || true
  echo ""
  echo "--- Hydra ---"
  (hydra -h 2>&1 || true) | head -n 2
  echo ""
  echo "--- Curl ---"
  curl --version | head -n 2
  echo ""
  echo "--- SearchSploit ---"
  (searchsploit --help 2>&1 || true) | head -n 5
  echo ""
  echo "--- Python3 ---"
  python3 --version
  echo ""
  echo "--- SMBClient ---"
  smbclient --version || true
} | tee "$OUT/03_tool_versions.log"

echo "[OK] Verificación Fase 0 completada en $OUT"
