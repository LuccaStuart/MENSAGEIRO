#!/bin/bash
set -euo pipefail
INTER=/dados/intermediaria
CNF=/app/openssl/intermediaria.cnf

[ $# -eq 1 ] || { echo "uso: revogar.sh <serial_hex | id_do_usuario>" >&2; exit 2; }
alvo="$1"

if [ -f "/dados/publico/${alvo}.pem" ]; then
  serial=$(openssl x509 -in "/dados/publico/${alvo}.pem" -noout -serial | cut -d= -f2)
else
  serial="$alvo"
fi
serial=$(echo "$serial" | tr 'a-f' 'A-F')

cert="$INTER/newcerts/${serial}.pem"
[ -f "$cert" ] || { echo "RECUSADO: serial $serial não encontrado" >&2; exit 1; }

openssl ca -config "$CNF" -revoke "$cert" -crl_reason affiliationChanged \
  -passin env:AC_SENHA_INTERMEDIARIA
/app/scripts/gerar_lcr.sh
echo "REVOGADO: serial $serial"