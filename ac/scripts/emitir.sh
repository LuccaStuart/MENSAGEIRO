#!/bin/bash
set -euo pipefail
INTER=/dados/intermediaria
CNF=/app/openssl/intermediaria.cnf

recusar() { echo "RECUSADO: $1" >&2; exit 1; }
uso() { echo "uso: emitir.sh servidor <csr> | emitir.sh usuario <id> <csr>" >&2; exit 2; }

tipo="${1:-}"
case "$tipo" in
  servidor)
    [ $# -eq 2 ] || uso
    csr="$2"; cn_esperado="mensageiro.lab"; ext="ext_servidor"; dias=90
    export SAN="DNS:mensageiro.lab"
    destino_dir=/dados/servidor; destino="$destino_dir/servidor.pem"
    ;;
  usuario)
    [ $# -eq 3 ] || uso
    id="$2"; csr="$3"
    [[ "$id" =~ ^[a-z0-9_-]+$ ]] || recusar "identificador inválido (use a-z, 0-9, _ e -)"
    cn_esperado="$id"; ext="ext_usuario"; dias=365
    export SAN="email:${id}@cerradosaude.lab"
    destino_dir=/dados/publico; destino="$destino_dir/${id}.pem"
    ;;
  *) uso ;;
esac

[ -f "$csr" ] || recusar "arquivo CSR não encontrado"

# 1) Prova de posse: a assinatura do CSR deve conferir
saida=$(openssl req -in "$csr" -noout -verify 2>&1 || true)
grep -q "verify OK" <<< "$saida" || recusar "assinatura do CSR não confere (prova de posse falhou)"

# 2) Recusar CSR que peça CA:TRUE
if openssl req -in "$csr" -noout -text | grep -qi "CA:TRUE"; then
  recusar "o CSR pede CA:TRUE"
fi

# 3) O nome comum deve ser o esperado
cn=$(openssl req -in "$csr" -noout -subject -nameopt RFC2253 | sed -n 's/.*CN=\([^,]*\).*/\1/p')
[ "$cn" = "$cn_esperado" ] || recusar "nome comum '$cn' diferente do esperado '$cn_esperado'"

# Emissão pela intermediária
mkdir -p "$destino_dir"
openssl ca -batch -config "$CNF" -extensions "$ext" -days "$dias" -notext \
  -passin env:AC_SENHA_INTERMEDIARIA -in "$csr" -out "$destino"

if [ "$tipo" = "servidor" ]; then
  # nginx espera: certificado do servidor seguido da intermediária
  cat "$destino" /dados/publico/intermediaria.pem > "$destino_dir/servidor-cadeia.pem"
fi

serial=$(openssl x509 -in "$destino" -noout -serial | cut -d= -f2)
echo "EMITIDO: $destino (serial $serial)"