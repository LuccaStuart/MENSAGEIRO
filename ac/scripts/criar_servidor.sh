#!/bin/bash
set -euo pipefail
: "${SERVIDOR_SENHA_CHAVE:?defina SERVIDOR_SENHA_CHAVE no .env}"

SRV=/dados/servidor
mkdir -p "$SRV"

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
  -aes-256-cbc -pass env:SERVIDOR_SENHA_CHAVE -out "$SRV/servidor.key"
chmod 600 "$SRV/servidor.key"

openssl req -new -config /app/openssl/intermediaria.cnf \
  -key "$SRV/servidor.key" -passin env:SERVIDOR_SENHA_CHAVE \
  -subj "/O=Rede Cerrado Saude/CN=mensageiro.lab" -out /tmp/servidor.csr

/app/scripts/emitir.sh servidor /tmp/servidor.csr