# Mensageiro Seguro com Docker

Projeto final da disciplina de Criptografia Aplicada.

**Aluno:** Lucas (preencher o nome completo) — matrícula 20232002800446

Mensageiro para a Rede Cerrado Saúde trocar laudos entre clínicas. O servidor é tratado como
**não confiável**: ele guarda e entrega as mensagens, mas não consegue lê-las nem forjá-las.

## Início rápido

Requisitos: [Docker](https://docs.docker.com/get-docker/) com Docker Compose v2 e Git
(no Windows, o Git Bash, que vem com o Git, executa o `testar.sh`).

```bash
git clone https://github.com/LuccaStuart/MENSAGEIRO.git
cd MENSAGEIRO
docker compose up -d --build
./testar.sh        # no PowerShell: & "C:\Program Files\Git\bin\bash.exe" testar.sh
```

O `testar.sh` cria o `.env` a partir do `.env.exemplo` (se ainda não existir), recria a AC do zero,
registra Alice, Bruno e Eva, troca mensagens, executa os dez ataques e termina com
`37 de 37 testes aprovados.` Para usar o sistema passo a passo, veja [Como subir o sistema](#como-subir-o-sistema).

## Sumário

1. [Arquitetura](#arquitetura)
2. [Como subir o sistema](#como-subir-o-sistema)
3. [Como usar](#como-usar)
4. [Testes automatizados](#testes-automatizados)
5. [Cenários de ataque](#cenários-de-ataque)
6. [Decisões de projeto (Etapa 5)](#decisões-de-projeto-etapa-5)
7. [Outras decisões de segurança](#outras-decisões-de-segurança)
8. [Limitações](#limitações)

---

## Arquitetura

```
 cliente (alice/bruno/eva) --HTTPS + mTLS--> proxy (nginx, :8443) --HTTP interno--> servidor (API)
                                               ^
                 ac (raiz + intermediária) ----+ certificados e LCR
```

| Serviço | Função | Observações |
|---|---|---|
| `ac` | AC raiz (ECDSA P-384, 10 anos) e AC intermediária (P-256, `pathlen:0`); emite e revoga certificados | A chave da raiz só é usada para emitir a intermediária e a LCR inicial da raiz |
| `proxy` | nginx: única porta exposta (8443), só TLS 1.3, exige certificado de cliente e aplica a LCR | Repassa a identidade do cliente ao servidor nos cabeçalhos `X-Cliente-*` |
| `servidor` | API Flask: diretório de chaves públicas e caixas de entrada | Usa `expose`, sem porta no hospedeiro; guarda só dados públicos ou cifrados |
| `cliente` | CLI `mensageiro.py`, usado por Alice, Bruno e Eva | Cada usuário tem o próprio volume (`dados_alice`, `dados_bruno`, `dados_eva`) |

O sistema tem **duas camadas de proteção independentes**:

- **Transporte (TLS 1.3 + mTLS):** controla quem entra. Sem certificado emitido pela AC do
  projeto, ou com certificado revogado, a conexão é recusada no proxy.
- **Mensagem (cifragem de ponta a ponta + assinatura):** protege o conteúdo de Alice até Bruno,
  mesmo que o proxy ou o servidor sejam comprometidos.

### Estrutura do repositório

```
mensageiro/
├── docker-compose.yml
├── .env.exemplo          modelo do .env (o .env real fica fora do Git)
├── testar.sh             testes automatizados (Etapa 8)
├── ac/
│   ├── Dockerfile
│   ├── openssl/          raiz.cnf, intermediaria.cnf
│   └── scripts/          criar_raiz, criar_intermediaria, criar_servidor, emitir,
│                         revogar, gerar_lcr, iniciar_ac
├── proxy/nginx.conf
├── servidor/             app.py (API), Dockerfile, requirements.txt
└── cliente/              mensageiro.py (CLI), cripto.py (funções criptográficas),
                          Dockerfile, requirements.txt
```

### Onde fica cada chave

| Chave | Gerada em | Guardada em |
|---|---|---|
| Privada da AC raiz | `ac` | volume `dados_ac`, cifrada com `AC_SENHA_RAIZ` |
| Privada da AC intermediária | `ac` | volume `dados_ac`, cifrada com `AC_SENHA_INTERMEDIARIA` |
| Privada do servidor (TLS) | `ac` | volume `pki_servidor`, cifrada com `SERVIDOR_SENHA_CHAVE` |
| Privadas do usuário (P-256, Ed25519, X25519) | `cliente` | `cofre.bin` no volume do usuário, cifrado com a senha dele |
| Efêmera X25519 | `cliente`, por mensagem | só na memória, descartada após o envio |
| Chave AES da mensagem | derivada nos dois clientes (HKDF) | só na memória |

---

## Como subir o sistema

Requisitos: Docker com Docker Compose v2.

```bash
cp .env.exemplo .env          # no Windows: copy .env.exemplo .env  (depois troque as senhas)
docker compose up -d --build
docker compose exec ac /app/scripts/iniciar_ac.sh
docker compose restart proxy
docker compose ps             # os quatro serviços devem estar em execução
```

`iniciar_ac.sh` cria a AC raiz, a AC intermediária, a LCR e o certificado do servidor
(`mensageiro.lab`). O proxy precisa ser reiniciado depois, para carregar esses arquivos.

Para começar do zero, apagando todos os dados: `docker compose down -v`.

---

## Como usar

Todos os comandos do cliente são executados com `docker compose exec cliente python mensageiro.py ...`.
As senhas são pedidas no terminal (no mínimo 8 caracteres) e não aparecem enquanto são digitadas.

### Registrar um usuário

A chave privada nunca sai do contêiner do cliente; só o pedido de certificado (CSR) vai para a AC.
Por isso o registro tem três passos:

```bash
docker compose exec cliente python mensageiro.py registrar alice                    # gera as chaves e o CSR
docker compose exec ac /app/scripts/emitir.sh usuario alice /dados/pedidos/alice.csr  # a AC emite
docker compose exec cliente python mensageiro.py publicar alice                     # publica o pacote
```

Repetir para `bruno` e `eva`.

### Trocar mensagens

```bash
docker compose exec cliente python mensageiro.py -u alice diretorio
docker compose exec cliente python mensageiro.py -u alice enviar bruno "Laudo do paciente 4471: normal"
docker compose exec cliente python mensageiro.py -u bruno receber
docker compose exec cliente python mensageiro.py -u bruno historico
```

### Verificações úteis

```bash
# extensões de um certificado de usuário
docker compose exec ac openssl x509 -in /dados/publico/alice.pem -noout -text

# arquivo de chaves cifrado (nenhum trecho legível)
docker compose exec cliente sh -c "od -A x -t x1z /dados/alice/cofre.bin | head -8"

# envelopes guardados no servidor (o texto não aparece)
docker compose exec servidor sh -c "cat /dados/caixas/bruno/*.json"

# acesso sem certificado de cliente (recusado com HTTP 400)
docker compose exec cliente curl -s --cacert /pki/publico/raiz.pem https://mensageiro.lab:8443/saude
```

### Revogar um certificado

```bash
docker compose exec ac /app/scripts/revogar.sh eva     # aceita o identificador ou o número de série
docker compose exec proxy nginx -s reload             # o nginx só relê a LCR ao recarregar
```

---

## Testes automatizados

Com os contêineres construídos (`docker compose up -d --build`):

```bash
./testar.sh                                          # Linux, macOS ou Git Bash
& "C:\Program Files\Git\bin\bash.exe" testar.sh     # PowerShell no Windows
```

O script recria tudo do zero (inclusive a AC), registra Alice, Bruno e Eva, troca mensagens nos dois
sentidos, executa os dez cenários de ataque (incluindo a revogação) e imprime `OK` ou `FALHOU` em cada
um dos 37 testes, com o total no final. A saída completa de cada comando fica em `testar.log`.
Em um clone limpo, se não houver `.env`, ele é criado a partir de `.env.exemplo`.

---

## Cenários de ataque

```bash
docker compose exec cliente python mensageiro.py -u eva atacar todos      # os nove primeiros
docker compose exec cliente python mensageiro.py -u eva atacar <cenario>  # um de cada vez
```

| Cenário | O que Eva faz | O que bloqueia |
|---|---|---|
| `sem-certificado` | conecta-se sem certificado de cliente | proxy: `ssl_verify_client on` (HTTP 400) |
| `ac-falsa` | cria a própria AC, com o mesmo nome da AC do projeto, e um certificado `CN=alice` | proxy: a cadeia não leva à raiz do projeto; o nome igual não basta, vale a assinatura |
| `publicar-como-bruno` | publica um pacote com o identificador `bruno` | servidor: o CN do certificado do mTLS (`eva`) não é o identificador do pacote |
| `ler-servidor` | lê todos os arquivos do servidor e tenta decifrar os envelopes de Bruno | cifragem de ponta a ponta: o servidor só guarda cifrado e a chave X25519 de Eva não abre envelopes de Bruno |
| `adulterar` | altera um bit do cifrado de um envelope e o cabeçalho de outro | assinatura Ed25519 (e, por trás dela, o GCM com o cabeçalho como AAD) |
| `redirecionar` | move envelopes de Bruno para a própria caixa, um intacto e outro com `para: eva` | verificação 1 (destinatário não confere) e assinatura inválida |
| `repetir` | devolve a Bruno uma cópia de um envelope já entregue | verificação 5: o identificador já está no registro de recebidos |
| `falsificar` | envia a Bruno uma mensagem com remetente `alice`, assinada com a chave de Eva | servidor recusa pela API (remetente ≠ certificado); pelo servidor invadido, Bruno recusa a assinatura |
| `trocar-chave` | troca no servidor o pacote de Bruno por um com as chaves de Eva | cliente de Alice: alerta de chave alterada (chave fixada) e recusa do pacote, cujo certificado é de Eva |
| `revogado` | tenta conectar-se depois de a AC revogar o certificado dela | proxy: o número de série está na LCR |

O cenário `revogado` deve ser o último: depende de a AC revogar o certificado de Eva antes
(`revogar.sh eva` e `nginx -s reload`) e, depois dele, Eva não consegue mais se conectar.

### Simulação de servidor invadido

Para os cenários que exigiriam privilégios que Eva não tem (ler o banco do servidor, alterar
envelopes, substituir um pacote), o volume do servidor é montado no cliente em `/invadido/servidor`,
como o enunciado permite. **Essa montagem existe somente para simular um servidor comprometido.**
Ela mostra que, mesmo com acesso total aos dados do servidor, Eva não lê nem forja mensagens.
Nesses cenários, Alice e Bruno atuam como vítimas: o comando pede as senhas deles apenas para simular
os envios e recebimentos legítimos.

---

## Decisões de projeto (Etapa 5)

**Por que a chave X25519 é efêmera.** Cada mensagem usa um par X25519 novo, descartado logo após o
envio. Assim, cada mensagem tem uma chave AES própria: descobrir a chave de uma mensagem não revela as
outras, e duas mensagens com o mesmo texto produzem envelopes completamente diferentes. Também impede
que a mesma combinação de chaves seja reutilizada, o que facilitaria correlacionar ou atacar mensagens.

**Por que o cabeçalho entra como AAD, e não é cifrado.** O servidor precisa ler o destinatário para
entregar o envelope, e o destinatário precisa da chave efêmera e do sal para derivar a chave antes de
decifrar. Por isso o cabeçalho fica em claro. Como AAD, ele é autenticado pelo GCM: qualquer alteração
(trocar o destinatário, o momento ou o sal) faz a decifragem falhar.

**Por que se assina o texto cifrado, e não o texto claro.** O destinatário verifica a assinatura antes
de decifrar, descartando envelopes forjados sem gastar processamento e sem expor mensagens de erro da
decifragem a um atacante. Assinar o cifrado também protege o cabeçalho e o nonce, e a assinatura não
revela nada sobre o conteúdo.

**Por que o remetente e o destinatário entram no info da HKDF.** A chave derivada fica presa àquele
par. Se alguém trocar o remetente ou o destinatário do cabeçalho, o outro lado deriva uma chave
diferente e a decifragem falha. Isso impede redirecionar um envelope para outra pessoa ou fazê-lo
parecer vir de outro remetente.

### Formato do envelope

```
envelope = {
  cabecalho:  { versao, de, para, id (16 bytes), momento, efemera_pub, sal (16 bytes) },
  nonce:      12 bytes aleatórios,
  cifrado:    AES-256-GCM(texto), AAD = cabeçalho serializado,
  assinatura: Ed25519( tamanho(cabeçalho) || cabeçalho || nonce || cifrado )
}
chave AES = HKDF-SHA256(X25519(efêmera, X25519 do destinatário), sal, info = "mensageiro-v1|de|para")
```

O tamanho do cabeçalho vai na frente dos dados assinados para que só exista uma forma de separar
cabeçalho, nonce e cifrado: ninguém consegue mover bytes de um campo para outro sem invalidar a
assinatura. O cabeçalho é serializado de forma canônica (JSON com chaves ordenadas), para que remetente
e destinatário obtenham exatamente os mesmos bytes.

As funções `cifrar_mensagem` e `abrir_envelope`, em `cliente/cripto.py`, implementam o envio e o
recebimento, com os passos numerados em comentários na ordem do enunciado.

---

## Outras decisões de segurança

**PKI.** A AC ignora qualquer extensão pedida no CSR (`copy_extensions = none`) e aplica só as
próprias. O script de emissão ainda recusa explicitamente um CSR cuja assinatura não confira (prova de
posse), um CSR que peça `CA:TRUE` e um CSR cujo nome comum não seja o identificador esperado. A raiz e a
intermediária publicam LCRs, e o proxy verifica as duas.

**Proteção em repouso.** O `cofre.bin` de cada usuário tem o formato `sal (16) || nonce (12) ||
AES-256-GCM(conteúdo)`, com a chave derivada da senha por scrypt (n = 2^15, r = 8, p = 1) e o
identificador do usuário como AAD. Não há cabeçalho nem nomes de campo em texto claro. Uma senha errada,
um arquivo adulterado e um arquivo inexistente produzem a mesma mensagem (`senha incorreta ou arquivo de
chaves indisponível`), sem revelar qual foi o caso. O cofre também guarda as chaves fixadas, os
identificadores já recebidos e as mensagens lidas.

**Pacote de chaves.** O pacote publicado contém identificador, chaves públicas Ed25519 e X25519,
certificado e data. O campo `vinculo` é uma assinatura ECDSA, feita com a chave do certificado, sobre as
chaves Ed25519 e X25519: prova que o dono do certificado é quem publicou essas chaves. O pacote inteiro
também é assinado com a chave Ed25519. O cliente valida tudo localmente (cadeia até a raiz, validade,
LCR, nome comum, `clientAuth`, vínculo e assinatura), sem confiar no servidor.

**Chave fixada no primeiro uso.** A impressão digital (SHA-256) das chaves públicas de cada contato
fica no cofre. Se mudar depois, o cliente mostra um alerta e só aceita com confirmação explícita
(`CONFIRMO`, ou `--aceitar-nova-chave`). No recebimento, uma chave diferente da fixada faz a mensagem ser
descartada.

**Recebimento.** As seis verificações são feitas nesta ordem: destinatário; pacote do remetente
(cadeia, validade, LCR e chave fixada); assinatura; carimbo de tempo (até 5 minutos no futuro e 7 dias
no passado); identificador ainda não recebido; decifragem AES-GCM. A assinatura é verificada antes da
decifragem, para que os erros da decifragem não sirvam de oráculo. O cofre é gravado antes de o
recebimento ser confirmado ao servidor: se o processo cair no meio, o registro de identificadores não
se perde. Mensagens descartadas mostram um motivo curto na tela; os detalhes vão para `registro.log`, no
volume do usuário.

**Identidade no servidor.** O servidor recusa toda requisição cujo cabeçalho `X-Cliente-Verificado`
não seja `SUCCESS`. Só o proxy alcança o servidor, e o `proxy_set_header` sobrescreve qualquer valor
desses cabeçalhos enviado pelo cliente. O servidor só aceita a publicação de um pacote, ou o envio de
um envelope, se o identificador (ou o remetente) coincidir com o nome comum do certificado.

**Chave do mTLS no cliente.** O módulo `ssl` do Python só lê a chave privada de um arquivo. A chave
P-256 é gravada em `/dev/shm` (memória, não disco), cifrada com uma senha aleatória de uso único, e o
arquivo é apagado logo após a leitura. O cliente confia somente na AC raiz do projeto, nunca nas ACs
públicas do sistema.

**Sem criptografia feita à mão.** Todas as operações usam a biblioteca `cryptography` (cliente) e o
OpenSSL (AC e nginx).

---

## Limitações

- **Metadados visíveis.** O conteúdo é protegido de ponta a ponta, mas os metadados (quem fala com
  quem, quando e o tamanho aproximado das mensagens) continuam visíveis ao proxy e ao servidor.
  Escondê-los exigiria técnicas adicionais, fora do escopo deste trabalho.
- **Confiança no primeiro uso.** A fixação de chave protege contra trocas posteriores, mas não contra
  uma substituição feita antes do primeiro contato. Neste projeto, a validação do certificado do pacote
  cobre esse caso, a menos que a própria AC seja comprometida.
- **Revogação só ao recarregar.** O nginx lê a LCR ao iniciar ou recarregar; depois de uma revogação é
  preciso executar `nginx -s reload`.
- **Um contêiner para os três usuários.** Alice, Bruno e Eva usam o mesmo serviço `cliente`, cada um
  com o próprio volume e cofre cifrado. Em produção, cada usuário teria o próprio dispositivo.
- **Emissão manual.** A AC é operada pelos scripts; não há fluxo automático de aprovação de pedidos.
- **Senhas de laboratório.** Os valores de `.env.exemplo` e do `testar.sh` servem apenas para os testes.