#!/bin/bash
# ==============================================================================
# PAI 5 (RedTeamPro) - Fase 1: Reconocimiento Activo (NIST SP 800-115 Discovery)
# Ejecutado desde el contenedor atacante pai5-attacker (172.28.0.20)
# Objetivo único autorizado: 172.28.0.10 (pai5-target en red aislada)
# ==============================================================================
set -euo pipefail

TARGET="172.28.0.10"
OUT="/workspace/evidencias/01_reconocimiento"
mkdir -p "$OUT"

echo "=== [1] Descubrimiento de host (ICMP / ARP / Ping Scan) ===" | tee "$OUT/01_host_discovery.log"
nmap -sn "$TARGET" | tee -a "$OUT/01_host_discovery.log"

echo ""
echo "=== [2] Escaneo completo de puertos TCP (-p-) + Versiones (-sV) + Scripts (-sC) + OS (-O) ==="
nmap -p- -sS -sV -sC -O -T4 --reason "$TARGET" -oA "$OUT/nmap_full" | tee "$OUT/02_nmap_full.log"

echo ""
echo "=== [3] Inspección de banners y servicios remotos ===" | tee "$OUT/03_banners_servicios.log"

echo "--- Banner FTP (21/tcp) ---" | tee -a "$OUT/03_banners_servicios.log"
(echo "QUIT"; sleep 1) | nc -nv -w 3 "$TARGET" 21 2>&1 | tee -a "$OUT/03_banners_servicios.log" || true

echo "--- Banner SSH (22/tcp) ---" | tee -a "$OUT/03_banners_servicios.log"
(sleep 1) | nc -nv -w 3 "$TARGET" 22 2>&1 | tee -a "$OUT/03_banners_servicios.log" || true

echo "--- Banner SMTP (25/tcp) ---" | tee -a "$OUT/03_banners_servicios.log"
(echo "QUIT"; sleep 1) | nc -nv -w 3 "$TARGET" 25 2>&1 | tee -a "$OUT/03_banners_servicios.log" || true

echo "--- Cabeceras HTTP Apache (80/tcp) ---" | tee -a "$OUT/03_banners_servicios.log"
curl -i -sS --max-time 5 "http://$TARGET/" | head -n 25 | tee -a "$OUT/03_banners_servicios.log" || true

echo "--- Cabeceras Tomcat (8180/tcp) ---" | tee -a "$OUT/03_banners_servicios.log"
curl -I -sS --max-time 5 "http://$TARGET:8180/" | tee -a "$OUT/03_banners_servicios.log" || true

echo "--- Servicios RPC / NFS (111/tcp, 2049/tcp) ---" | tee -a "$OUT/03_banners_servicios.log"
rpcinfo -p "$TARGET" 2>&1 | tee -a "$OUT/03_banners_servicios.log" || true
showmount -e "$TARGET" 2>&1 | tee -a "$OUT/03_banners_servicios.log" || true

echo "--- Recursos Samba (139/445/tcp) ---" | tee -a "$OUT/03_banners_servicios.log"
smbclient -L "//$TARGET" -N 2>&1 | tee -a "$OUT/03_banners_servicios.log" || true

echo "--- Banner IRC (6667/tcp) ---" | tee -a "$OUT/03_banners_servicios.log"
(echo "QUIT"; sleep 2) | nc -nv -w 4 "$TARGET" 6667 2>&1 | tee -a "$OUT/03_banners_servicios.log" || true

echo "--- Comprobación MySQL (3306/tcp) ---" | tee -a "$OUT/03_banners_servicios.log"
nc -nv -w 3 "$TARGET" 3306 2>&1 | tee -a "$OUT/03_banners_servicios.log" || true

echo "[OK] Reconocimiento completado. Evidencias guardadas en $OUT"
