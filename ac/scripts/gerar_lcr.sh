#!/bin/bash
set -euo pipefail
INTER=/dados/intermediaria
CNF=/app/openssl/intermediaria.cnf

openssl ca -config "$CNF" -gencrl -passin env:AC_SENHA_INTERMEDIARIA \
  -out "$INTER/crl/intermediaria.crl.pem"

cp "$INTER/crl/intermediaria.crl.pem" /dados/publico/intermediaria.crl.pem
# nginx lê as duas LCRs (raiz + intermediária) de um único arquivo PEM
cat /dados/publico/raiz.crl.pem /dados/publico/intermediaria.crl.pem > /dados/publico/lcr.pem
echo "LCR atualizada: /dados/publico/lcr.pem"