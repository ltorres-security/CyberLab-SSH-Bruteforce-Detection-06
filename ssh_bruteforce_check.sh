#!/bin/bash
# CyberLab - SSH brute-force log analyzer
# Uso: ./ssh_bruteforce_check.sh ["<since>"] ["<until>"]
# Sin argumentos, analiza los ultimos 10 minutos.

THRESHOLD=5
SINCE="${1:-10 minutes ago}"
UNTIL="${2:-now}"

echo "Analizando intentos fallidos de SSH entre '$SINCE' y '$UNTIL'..."
echo "Umbral de alerta: $THRESHOLD intentos"
echo ""

journalctl -u ssh --since "$SINCE" --until "$UNTIL" --no-pager \
  | grep "Failed password" \
  | awk '{print $11}' \
  | sort \
  | uniq -c \
  | while read -r count ip; do
      if [ "$count" -ge "$THRESHOLD" ]; then
          echo "[ALERTA] Posible fuerza bruta SSH desde $ip — $count intentos fallidos"
      else
          echo "[info] $ip tuvo $count intento(s) fallido(s) (bajo el umbral)"
      fi
    done
