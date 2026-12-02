#!/bin/bash
set -euo pipefail
: "${MATRICULA:?defina MATRICULA no .env}"
: "${AC_SENHA_RAIZ:?}"
: "${AC_SENHA_INTERMEDIARIA:?}"

RAIZ=/dados/raiz
INTER=/dados/intermediaria
CNF_R=/app/openssl/raiz.cnf
CNF_I=/app/openssl/intermediaria.cnf

if [ -f "$INTER/certs/intermediaria.pem" ]; then
  echo "A AC intermediária já existe. Abortando." >&2; exit 1
fi

mkdir -p "$INTER"/{private,certs,newcerts,crl,csr}
chmod 700 "$INTER/private"
touch "$INTER/index.txt"
echo 1000 > "$INTER/serial"
echo 1000 > "$INTER/crlnumber"

# Chave ECDSA P-256 cifrada e CSR
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
  -aes-256-cbc -pass env:AC_SENHA_INTERMEDIARIA \
  -out "$INTER/private/intermediaria.key"
chmod 400 "$INTER/private/intermediaria.key"

openssl req -new -config "$CNF_I" \
  -key "$INTER/private/intermediaria.key" -passin env:AC_SENHA_INTERMEDIARIA \
  -subj "/O=Rede Cerrado Saude/CN=AC Intermediaria Mensageiro ${MATRICULA}" \
  -out "$INTER/csr/intermediaria.csr"

# ÚNICO uso da chave da raiz: assinar a intermediária
openssl ca -batch -config "$CNF_R" -extensions v3_intermediaria \
  -days 1825 -notext -passin env:AC_SENHA_RAIZ \
  -in "$INTER/csr/intermediaria.csr" -out "$INTER/certs/intermediaria.pem"

# LCR da raiz (vazia, validade longa). Também usa a chave da raiz, só aqui.
openssl ca -config "$CNF_R" -gencrl -passin env:AC_SENHA_RAIZ \
  -out "$RAIZ/crl/raiz.crl.pem"

cp "$INTER/certs/intermediaria.pem" /dados/publico/intermediaria.pem
cp "$RAIZ/crl/raiz.crl.pem" /dados/publico/raiz.crl.pem
cat /dados/publico/intermediaria.pem /dados/publico/raiz.pem > /dados/publico/cadeia.pem

openssl verify -CAfile /dados/publico/raiz.pem /dados/publico/intermediaria.pem

# LCR da intermediária (vazia por enquanto) e arquivo combinado
/app/scripts/gerar_lcr.sh
echo "AC intermediária criada. A chave da raiz não é mais usada."