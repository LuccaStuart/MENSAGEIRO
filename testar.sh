#!/usr/bin/env bash
# Testes automatizados do mensageiro (Etapa 8).
# Uso, a partir da pasta do projeto:  docker compose up -d --build  e depois  ./testar.sh
# Recria tudo do zero (AC, servidor e usuários), troca mensagens e executa todos os ataques.

export MSYS_NO_PATHCONV=1   # Git Bash no Windows: não converter caminhos como /app/... em C:/...

LOG="testar.log"
: > "$LOG"

# Clone limpo: o .env (fora do Git) ainda não existe. Usa os valores de laboratório do exemplo.
if [ ! -f .env ]; then
  cp .env.exemplo .env
  echo "Arquivo .env criado a partir de .env.exemplo (valores de laboratório)."
fi

# Senhas apenas do laboratório de testes (os volumes são apagados no início de cada execução).
SENHA_ALICE="alice-teste-123"
SENHA_BRUNO="bruno-teste-123"
SENHA_EVA="eva-teste-12345"

aprovados=0
total=0

# ------------------------------------------------------------------ helpers

registrar_saida() { printf '\n$ %s\n%s\n' "$1" "$2" >> "$LOG"; }

resultado() {   # resultado <descrição> <0=passou>
  total=$((total + 1))
  if [ "$2" -eq 0 ]; then
    aprovados=$((aprovados + 1))
    printf 'OK      %s\n' "$1"
  else
    printf 'FALHOU  %s\n' "$1"
  fi
}

# deve_passar <descrição> <comando...>: o comando precisa terminar com sucesso
deve_passar() {
  local desc="$1"; shift
  local saida; saida=$("$@" 2>&1); local rc=$?
  registrar_saida "$*" "$saida"
  resultado "$desc" "$rc"
}

# deve_falhar <descrição> <comando...>: o comando precisa terminar com erro
deve_falhar() {
  local desc="$1"; shift
  local saida; saida=$("$@" 2>&1); local rc=$?
  registrar_saida "$*" "$saida"
  [ "$rc" -ne 0 ]; resultado "$desc" $?
}

# deve_conter <descrição> <texto esperado> <comando...>: a saída precisa conter o texto
deve_conter() {
  local desc="$1" esperado="$2"; shift 2
  local saida; saida=$("$@" 2>&1)
  registrar_saida "$*" "$saida"
  printf '%s' "$saida" | grep -qF -- "$esperado"; resultado "$desc" $?
}

# deve_nao_conter <descrição> <texto proibido> <comando...>
deve_nao_conter() {
  local desc="$1" proibido="$2"; shift 2
  local saida; saida=$("$@" 2>&1)
  registrar_saida "$*" "$saida"
  ! printf '%s' "$saida" | grep -qF -- "$proibido"; resultado "$desc" $?
}

secao() { printf '\n== %s\n' "$1"; }

AC()  { docker compose exec -T ac "$@"; }
CLI() {
  docker compose exec -T \
    -e MENSAGEIRO_SENHA_ALICE="$SENHA_ALICE" \
    -e MENSAGEIRO_SENHA_BRUNO="$SENHA_BRUNO" \
    -e MENSAGEIRO_SENHA_EVA="$SENHA_EVA" \
    cliente python mensageiro.py "$@"
}
CURL() { docker compose exec -T cliente curl -s --cacert /pki/publico/raiz.pem "$@"; }

status_http() { CURL -o /dev/null -w '%{http_code}' "$@"; }

registrar_usuario() {
  local u="$1"
  CLI registrar "$u" &&
    AC /app/scripts/emitir.sh usuario "$u" "/dados/pedidos/$u.csr" &&
    CLI publicar "$u"
}

servidor_sem_porta() {
  local id portas
  id=$(docker compose ps -q servidor) || return 1
  portas=$(docker inspect -f '{{json .HostConfig.PortBindings}}' "$id") || return 1
  echo "PortBindings do servidor: $portas"
  [ "$portas" = "{}" ] || [ "$portas" = "null" ]
}

esperar_proxy() {
  for _ in $(seq 1 30); do
    CURL -o /dev/null https://mensageiro.lab:8443/saude >/dev/null 2>&1 && return 0
    sleep 1
  done
  return 1
}

# ------------------------------------------------------------------ testes

secao "Etapa 1 - Ambiente (recriado do zero)"
docker compose down -v >> "$LOG" 2>&1
docker compose up -d >> "$LOG" 2>&1
deve_passar "o servidor não publica porta para o hospedeiro" servidor_sem_porta
deve_conter "o servidor responde pelo nome na rede interna" '"status":"ok"' \
  docker compose exec -T cliente curl -s http://servidor:5000/saude

secao "Etapa 2 - Infraestrutura de chaves públicas"
deve_passar "AC raiz, AC intermediária e certificado do servidor criados" AC /app/scripts/iniciar_ac.sh
deve_conter "cadeia do servidor válida (raiz -> intermediária -> servidor)" ": OK" \
  AC openssl verify -CAfile /dados/publico/raiz.pem -untrusted /dados/publico/intermediaria.pem /dados/servidor/servidor.pem
deve_conter "intermediária com CA:TRUE e pathlen:0" "CA:TRUE, pathlen:0" \
  AC openssl x509 -in /dados/publico/intermediaria.pem -noout -text
docker compose restart proxy >> "$LOG" 2>&1
esperar_proxy; resultado "proxy no ar com o certificado do servidor" $?
n=$(docker compose ps --status running --services | wc -l)
[ "$n" -ge 4 ]; resultado "os quatro serviços estão em execução ($n)" $?

secao "Etapa 3 - HTTPS com TLS 1.3 e mTLS"
[ "$(status_http https://mensageiro.lab:8443/saude)" = "400" ]
resultado "acesso sem certificado de cliente recusado (HTTP 400)" $?
deve_falhar "TLS 1.2 recusado" CURL --tls-max 1.2 https://mensageiro.lab:8443/saude

secao "Etapa 4 - Chaves dos usuários"
for u in alice bruno eva; do
  deve_passar "registro de $u (chaves, certificado e pacote publicado)" registrar_usuario "$u"
done
deve_conter "certificado de alice: clientAuth" "TLS Web Client Authentication" \
  AC openssl x509 -in /dados/publico/alice.pem -noout -text
deve_conter "CSR adulterado recusado pela AC" "RECUSADO" \
  AC sh -c "sed '3s/[A-Z]/a/5' /dados/pedidos/alice.csr > /tmp/adulterado.csr && /app/scripts/emitir.sh usuario alice /tmp/adulterado.csr"
deve_conter "CSR pedindo CA:TRUE recusado pela AC" "RECUSADO: o CSR pede CA:TRUE" \
  AC sh -c "openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out /tmp/k.pem 2>/dev/null && openssl req -new -key /tmp/k.pem -subj /CN=alice -addext basicConstraints=critical,CA:TRUE -out /tmp/ca.csr && /app/scripts/emitir.sh usuario alice /tmp/ca.csr"
deve_passar "arquivo de chaves sem trechos legíveis" \
  docker compose exec -T cliente python -c "import sys; d=open('/dados/alice/cofre.bin','rb').read(); sys.exit(1 if any(t in d for t in (b'alice', b'PRIVATE', b'ed25519', b'x25519')) else 0)"
deve_conter "senha incorreta recusada com mensagem clara" "senha incorreta" \
  docker compose exec -T -e MENSAGEIRO_SENHA_ALICE=errada cliente python mensageiro.py -u alice diretorio
deve_conter "diretório do servidor lista bruno" "- bruno" CLI -u alice diretorio

secao "Etapas 5 e 6 - Troca de mensagens"
MARCADOR="Laudo-teste-$RANDOM$RANDOM"
deve_conter "alice envia a bruno (chave de bruno fixada)" "Mensagem enviada a bruno" CLI -u alice enviar bruno "$MARCADOR"
deve_nao_conter "o envelope guardado no servidor não contém o texto" "$MARCADOR" \
  docker compose exec -T servidor sh -c "cat /dados/caixas/bruno/*.json"
deve_conter "bruno recebe e lê a mensagem de alice" "alice -> bruno: $MARCADOR" CLI -u bruno receber
deve_conter "bruno responde a alice" "Mensagem enviada a alice" CLI -u bruno enviar alice "Recebido: $MARCADOR"
deve_conter "alice recebe a resposta de bruno" "bruno -> alice: Recebido: $MARCADOR" CLI -u alice receber
deve_conter "caixa de bruno vazia após a leitura" "Nenhuma mensagem nova" CLI -u bruno receber

secao "Etapa 7 - Ataques da Eva"
for cenario in sem-certificado ac-falsa publicar-como-bruno ler-servidor adulterar \
               redirecionar repetir falsificar trocar-chave; do
  deve_conter "ataque $cenario bloqueado" "[ataque $cenario] BLOQUEADO" CLI -u eva atacar "$cenario"
done
deve_passar "AC revoga o certificado de eva e gera nova LCR" AC /app/scripts/revogar.sh eva
deve_passar "nginx recarrega a LCR" docker compose exec -T proxy nginx -s reload
sleep 1
deve_conter "ataque revogado bloqueado" "[ataque revogado] BLOQUEADO" CLI -u eva atacar revogado
deve_conter "alice recusa enviar para eva (certificado revogado)" "certificado revogado" \
  CLI -u alice enviar eva "teste"

# ------------------------------------------------------------------ resumo
printf '\n%d de %d testes aprovados.\n' "$aprovados" "$total"
printf 'Detalhes de cada comando em %s\n' "$LOG"
[ "$aprovados" -eq "$total" ]