#!/bin/bash
set -euo pipefail
: "${MATRICULA:?defina MATRICULA no .env}"
: "${AC_SENHA_RAIZ:?defina AC_SENHA_RAIZ no .env}"

RAIZ=/dados/raiz
CNF=/app/openssl/raiz.cnf

if [ -f "$RAIZ/certs/raiz.pem" ]; then
  echo "A AC raiz já existe. Abortando." >&2; exit 1
fi

mkdir -p "$RAIZ"/{private,certs,newcerts,crl} /dados/publico
chmod 700 "$RAIZ/private"
touch "$RAIZ/index.txt"
echo 1000 > "$RAIZ/serial"
echo 1000 > "$RAIZ/crlnumber"

# Chave ECDSA P-384 cifrada com senha
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 \
  -aes-256-cbc -pass env:AC_SENHA_RAIZ -out "$RAIZ/private/raiz.key"
chmod 400 "$RAIZ/private/raiz.key"

# Certificado autoassinado, 10 anos
openssl req -new -x509 -config "$CNF" -extensions v3_raiz \
  -key "$RAIZ/private/raiz.key" -passin env:AC_SENHA_RAIZ \
  -sha384 -days 3650 \
  -subj "/O=Rede Cerrado Saude/CN=AC Raiz Mensageiro ${MATRICULA}" \
  -out "$RAIZ/certs/raiz.pem"

cp "$RAIZ/certs/raiz.pem" /dados/publico/raiz.pem
echo "AC raiz criada: /dados/publico/raiz.pem"