"""Interface de linha de comando do mensageiro seguro.

Uso (dentro do contêiner cliente):
  python mensageiro.py registrar <usuario>
  python mensageiro.py publicar <usuario>
  python mensageiro.py -u <usuario> diretorio
  python mensageiro.py -u <usuario> enviar <destinatario> "<texto>"
  python mensageiro.py -u <usuario> receber
  python mensageiro.py -u <usuario> historico
  python mensageiro.py -u eva atacar <cenario | todos>
"""
import argparse
import copy
import getpass
import http.client
import json
import os
import re
import ssl
import sys
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import cripto

HOST = os.environ.get("MENSAGEIRO_HOST", "mensageiro.lab")
PORTA = int(os.environ.get("MENSAGEIRO_PORTA", "8443"))
DADOS = Path(os.environ.get("MENSAGEIRO_DADOS", "/dados"))
PKI = Path(os.environ.get("MENSAGEIRO_PKI", "/pki/publico"))
PEDIDOS = Path(os.environ.get("MENSAGEIRO_PEDIDOS", "/pki/pedidos"))
# Volume do servidor montado no cliente SOMENTE para simular um servidor invadido (Etapa 7).
INVADIDO = Path(os.environ.get("MENSAGEIRO_INVADIDO", "/invadido/servidor"))
RAIZ = PKI / "raiz.pem"

ID_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
MSG_ID_RE = re.compile(r"^[0-9a-f]{32}$")
MSG_SENHA = "senha incorreta ou arquivo de chaves indisponível"


class Erro(Exception):
    """Erro exibido ao usuário, sem detalhes técnicos."""


# ------------------------------------------------------------------- cofre

def pasta_usuario(usuario: str) -> Path:
    if not ID_RE.match(usuario):
        raise Erro("identificador inválido (use letras minúsculas, números, _ ou -)")
    return DADOS / usuario


def caminho_cofre(usuario: str) -> Path:
    return pasta_usuario(usuario) / "cofre.bin"


_senhas = {}


def ler_senha(usuario: str, confirmar: bool = False, papel: str = "") -> str:
    """Pede a senha uma vez por execução. Para automação (testar.sh), aceita as variáveis
    MENSAGEIRO_SENHA_<USUARIO> ou MENSAGEIRO_SENHA."""
    if usuario in _senhas and not confirmar:
        return _senhas[usuario]
    senha = os.environ.get(f"MENSAGEIRO_SENHA_{usuario.upper()}") or os.environ.get("MENSAGEIRO_SENHA")
    if not senha:
        rotulo = f" ({papel})" if papel else ""
        senha = getpass.getpass(f"Senha de {usuario}{rotulo}: ")
        if confirmar:
            if len(senha) < 8:
                raise Erro("a senha precisa ter pelo menos 8 caracteres")
            if getpass.getpass("Repita a senha: ") != senha:
                raise Erro("as senhas não conferem")
    _senhas[usuario] = senha
    return senha


def abrir_cofre(usuario: str, senha: str) -> dict:
    try:
        dados = caminho_cofre(usuario).read_bytes()
    except OSError:
        raise Erro(MSG_SENHA) from None  # não revela se o arquivo existe
    try:
        return cripto.decifrar_cofre(dados, senha, usuario)
    except cripto.SenhaIncorreta:
        _senhas.pop(usuario, None)
        raise Erro(MSG_SENHA) from None


def salvar_cofre(usuario: str, senha: str, conteudo: dict):
    destino = caminho_cofre(usuario)
    destino.parent.mkdir(parents=True, exist_ok=True)
    tmp = destino.with_suffix(".tmp")
    tmp.write_bytes(cripto.cifrar_cofre(conteudo, senha, usuario))
    os.chmod(tmp, 0o600)
    os.replace(tmp, destino)  # troca atômica: nunca fica um cofre pela metade


def registrar_log(usuario: str, texto: str):
    """Detalhes técnicos vão para um arquivo de registro, não para a tela."""
    with open(pasta_usuario(usuario) / "registro.log", "a", encoding="utf-8") as f:
        f.write(f"{cripto.agora().isoformat(timespec='seconds')} {texto}\n")


# ----------------------------------------------------- conexão TLS + mTLS

class Conexao:
    """HTTPS com TLS 1.3, confiando somente na AC raiz do projeto e apresentando o certificado do usuário."""

    def __init__(self, usuario: str, cofre: dict):
        if not cofre.get("certificado"):
            raise Erro(f"{usuario} ainda não tem certificado: rode 'publicar {usuario}' primeiro")
        chave = cripto.chaves_do_cofre(cofre["chaves"])["p256"]
        self.ctx = criar_contexto_tls(cofre["certificado"].encode(), chave)

    def pedir(self, metodo: str, caminho: str, corpo=None):
        return requisicao(self.ctx, metodo, caminho, corpo)


def criar_contexto_tls(cert_pem: bytes = None, chave_privada=None):
    ctx = ssl.create_default_context(cafile=str(RAIZ))  # só a raiz do projeto, nenhuma AC pública
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    if cert_pem is None:
        return ctx
    # O ssl do Python só lê chave de arquivo. A chave vai para a memória (/dev/shm), cifrada
    # com uma senha aleatória de uso único, e o arquivo é apagado logo após a leitura.
    pasta_tmp = "/dev/shm" if os.path.isdir("/dev/shm") else None
    senha_tmp = os.urandom(16).hex().encode()
    pem = chave_privada.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.BestAvailableEncryption(senha_tmp))
    with tempfile.NamedTemporaryFile(dir=pasta_tmp, suffix=".pem") as f_chave, \
            tempfile.NamedTemporaryFile(dir=pasta_tmp, suffix=".pem") as f_cert:
        f_chave.write(pem)
        f_chave.flush()
        f_cert.write(cert_pem)
        f_cert.flush()
        ctx.load_cert_chain(f_cert.name, f_chave.name, password=senha_tmp)
    return ctx


def requisicao(ctx, metodo: str, caminho: str, corpo=None):
    conn = http.client.HTTPSConnection(HOST, PORTA, context=ctx, timeout=15)
    try:
        dados = json.dumps(corpo).encode() if corpo is not None else None
        conn.request(metodo, caminho, body=dados, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        texto = resp.read().decode(errors="replace")
    finally:
        conn.close()
    try:
        return resp.status, json.loads(texto)
    except json.JSONDecodeError:
        titulo = re.search(r"<title>(.*?)</title>", texto, re.S)  # páginas de erro do nginx
        return resp.status, {"erro": titulo.group(1).strip() if titulo else texto.strip()[:200]}


# ------------------------------------------------------------------ PKI

def carregar_pki():
    def cert(nome):
        return x509.load_pem_x509_certificate((PKI / nome).read_bytes())

    def lcr(nome):
        return x509.load_pem_x509_crl((PKI / nome).read_bytes())

    return cert("raiz.pem"), cert("intermediaria.pem"), lcr("raiz.crl.pem"), lcr("intermediaria.crl.pem")


def obter_pacote_validado(conexao: Conexao, usuario: str, cofre: dict = None) -> tuple:
    """Etapa 5, passo 1: baixa o pacote e valida tudo localmente, sem confiar no servidor."""
    status, pacote = conexao.pedir("GET", f"/diretorio/{usuario}")
    if status == 404:
        raise Erro(f"{usuario} não publicou chaves no servidor")
    if status != 200:
        raise Erro(f"falha ao obter o pacote de {usuario} ({status}): {pacote.get('erro')}")
    try:
        chaves = cripto.validar_pacote(pacote, usuario, *carregar_pki())
    except cripto.ErroValidacao as e:
        if cofre is not None:
            alertar_se_chave_mudou(cofre, usuario, pacote)
        raise Erro(f"pacote de {usuario} recusado: {e}") from None
    return pacote, chaves


def alertar_se_chave_mudou(cofre: dict, usuario: str, pacote: dict) -> bool:
    fixada = cofre["fixadas"].get(usuario)
    try:
        atual = cripto.impressao_digital(pacote)
    except (KeyError, TypeError, ValueError):
        atual = "(pacote ilegível)"
    if fixada is None or fixada == atual:
        return False
    print(f"ALERTA: as chaves de {usuario} mudaram desde o último contato!")
    print(f"  fixada:   {fixada}")
    print(f"  recebida: {atual}")
    print("  Isso pode ser uma troca legítima de chaves ou um ataque de substituição.")
    return True


def conferir_fixacao(cofre: dict, destinatario: str, pacote: dict, aceitar_nova: bool) -> bool:
    """Etapa 5, passo 2: fixa a chave no primeiro uso e alerta se ela mudar depois.

    Devolve True se o cofre mudou (e precisa ser salvo)."""
    atual = cripto.impressao_digital(pacote)
    if destinatario not in cofre["fixadas"]:
        cofre["fixadas"][destinatario] = atual
        print(f"Chave de {destinatario} fixada no primeiro uso: {atual[:16]}...")
        return True
    if not alertar_se_chave_mudou(cofre, destinatario, pacote):
        return False
    confirmado = aceitar_nova
    if not confirmado and sys.stdin.isatty():
        confirmado = input("  Digite CONFIRMO para confiar na nova chave: ").strip() == "CONFIRMO"
    if not confirmado:
        raise Erro(f"envio cancelado: chave de {destinatario} alterada e não confirmada")
    cofre["fixadas"][destinatario] = atual
    print(f"Nova chave de {destinatario} aceita por confirmação explícita.")
    return True


# ------------------------------------------------------- enviar e receber

def enviar_mensagem(usuario: str, destinatario: str, texto: str, aceitar_nova: bool = False) -> str:
    pasta_usuario(destinatario)
    if destinatario == usuario:
        raise Erro("não é possível enviar mensagem para si mesmo")
    senha = ler_senha(usuario)
    cofre = abrir_cofre(usuario, senha)
    conexao = Conexao(usuario, cofre)

    pacote, chaves_dest = obter_pacote_validado(conexao, destinatario, cofre)
    if conferir_fixacao(cofre, destinatario, pacote, aceitar_nova):
        salvar_cofre(usuario, senha, cofre)

    minhas = cripto.chaves_do_cofre(cofre["chaves"])
    envelope = cripto.cifrar_mensagem(usuario, destinatario, texto, minhas["ed25519"], chaves_dest["x25519"])

    status, resp = conexao.pedir("POST", "/mensagens", envelope)
    if status != 201:
        raise Erro(f"servidor recusou o envio ({status}): {resp.get('erro')}")
    return envelope["cabecalho"]["id"]


def receber_mensagens(usuario: str) -> dict:
    """Baixa a caixa de entrada e aplica as 6 verificações. Devolve {id: (aceita, texto_ou_motivo)}."""
    senha = ler_senha(usuario)
    cofre = abrir_cofre(usuario, senha)
    conexao = Conexao(usuario, cofre)

    status, resp = conexao.pedir("GET", "/mensagens")
    if status != 200:
        raise Erro(f"falha ao baixar mensagens ({status}): {resp.get('erro')}")
    envelopes = resp["envelopes"]
    if not envelopes:
        print("Nenhuma mensagem nova.")
        return {}

    minhas = cripto.chaves_do_cofre(cofre["chaves"])
    recebidos = set(cofre["recebidas"])
    chaves_validadas = {}

    def chave_do_remetente(de: str):
        """Verificação 2: pacote do remetente válido e igual à chave fixada."""
        if de not in chaves_validadas:
            if not isinstance(de, str) or not ID_RE.match(de):
                raise cripto.EnvelopeRecusado("remetente inválido")
            try:
                pacote, chaves = obter_pacote_validado(conexao, de)
            except Erro as e:
                raise cripto.EnvelopeRecusado(f"pacote do remetente inválido ({e})") from None
            atual = cripto.impressao_digital(pacote)
            fixada = cofre["fixadas"].get(de)
            if fixada is None:
                cofre["fixadas"][de] = atual
                print(f"Chave de {de} fixada no primeiro uso: {atual[:16]}...")
            elif fixada != atual:
                raise cripto.EnvelopeRecusado(f"chave de {de} diferente da fixada")
            chaves_validadas[de] = chaves["ed25519"]
        return chaves_validadas[de]

    resultados = {}
    for env in envelopes:
        cab = env.get("cabecalho", {}) if isinstance(env, dict) else {}
        msg_id = str(cab.get("id", "?"))
        try:
            texto = cripto.abrir_envelope(env, usuario, minhas["x25519"], chave_do_remetente, recebidos)
        except cripto.EnvelopeRecusado as e:
            print(f"Mensagem {msg_id[:8]} descartada: {e}")
            registrar_log(usuario, f"DESCARTADA id={msg_id} de={cab.get('de')} para={cab.get('para')} "
                                   f"momento={cab.get('momento')} motivo={e}")
            resultados[msg_id] = (False, str(e))
        else:
            momento = cripto.dt.datetime.fromtimestamp(cab["momento"], cripto.dt.timezone.utc)
            print(f"[{momento:%d/%m/%Y %H:%M} UTC] {cab['de']} -> {usuario}: {texto}")
            recebidos.add(msg_id)
            cofre["recebidas"].append(msg_id)
            cofre["mensagens"].append({"id": msg_id, "de": cab["de"], "momento": cab["momento"], "texto": texto})
            registrar_log(usuario, f"RECEBIDA id={msg_id} de={cab['de']}")
            resultados[msg_id] = (True, texto)

    # Primeiro grava o cofre (ids recebidos e mensagens, cifrados), depois confirma ao servidor.
    salvar_cofre(usuario, senha, cofre)
    for msg_id in resultados:
        if MSG_ID_RE.match(msg_id):
            conexao.pedir("DELETE", f"/mensagens/{msg_id}")
    return resultados


# ------------------------------------------------------------- comandos

def cmd_registrar(args):
    usuario = args.usuario_alvo
    if caminho_cofre(usuario).exists():
        raise Erro(f"{usuario} já está registrado neste volume")
    senha = ler_senha(usuario, confirmar=True)

    chaves = cripto.gerar_chaves()
    cofre = {
        "usuario": usuario,
        "chaves": cripto.chaves_para_cofre(chaves),
        "certificado": None,
        "fixadas": {},
        "recebidas": [],
        "mensagens": [],
    }
    salvar_cofre(usuario, senha, cofre)

    PEDIDOS.mkdir(parents=True, exist_ok=True)
    csr = PEDIDOS / f"{usuario}.csr"
    csr.write_bytes(cripto.gerar_csr(chaves["p256"], usuario))

    print(f"Chaves de {usuario} geradas (P-256, Ed25519, X25519) e gravadas cifradas em {caminho_cofre(usuario)}")
    print(f"CSR enviado para a AC: {csr}")
    print("Próximos passos, no hospedeiro:")
    print(f"  docker compose exec ac /app/scripts/emitir.sh usuario {usuario} /dados/pedidos/{usuario}.csr")
    print(f"  docker compose exec cliente python mensageiro.py publicar {usuario}")


def cmd_publicar(args):
    usuario = args.usuario_alvo
    pasta_usuario(usuario)
    senha = ler_senha(usuario)
    cofre = abrir_cofre(usuario, senha)
    chaves = cripto.chaves_do_cofre(cofre["chaves"])

    caminho_cert = PKI / f"{usuario}.pem"
    if not caminho_cert.exists():
        raise Erro(f"a AC ainda não emitiu o certificado de {usuario}")
    cert_pem = caminho_cert.read_text()
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    if not cripto.mesma_chave_publica(cert, chaves["p256"]):
        raise Erro("o certificado emitido não corresponde à chave deste usuário")
    try:
        cripto.validar_certificado_usuario(cert, usuario, *carregar_pki())
    except cripto.ErroValidacao as e:
        raise Erro(f"certificado recusado: {e}") from None

    cofre["certificado"] = cert_pem
    salvar_cofre(usuario, senha, cofre)

    pacote = cripto.montar_pacote(usuario, chaves, cert_pem)
    status, resp = Conexao(usuario, cofre).pedir("PUT", f"/diretorio/{usuario}", pacote)
    if status != 200:
        raise Erro(f"servidor recusou a publicação ({status}): {resp.get('erro')}")
    print(f"Pacote de chaves de {usuario} publicado no servidor.")
    print(f"Impressão digital: {cripto.impressao_digital(pacote)}")


def cmd_diretorio(args):
    usuario = exigir_usuario(args)
    cofre = abrir_cofre(usuario, ler_senha(usuario))
    status, resp = Conexao(usuario, cofre).pedir("GET", "/diretorio")
    if status != 200:
        raise Erro(f"falha ao consultar o diretório ({status}): {resp.get('erro')}")
    print("Usuários publicados no servidor:")
    for nome in resp["usuarios"]:
        print(f"  - {nome}")


def cmd_enviar(args):
    usuario = exigir_usuario(args)
    msg_id = enviar_mensagem(usuario, args.destinatario, args.texto, args.aceitar_nova_chave)
    print(f"Mensagem enviada a {args.destinatario} (id {msg_id}).")


def cmd_receber(args):
    receber_mensagens(exigir_usuario(args))


def cmd_historico(args):
    usuario = exigir_usuario(args)
    cofre = abrir_cofre(usuario, ler_senha(usuario))
    if not cofre["mensagens"]:
        print("Nenhuma mensagem guardada.")
    for m in cofre["mensagens"]:
        momento = cripto.dt.datetime.fromtimestamp(m["momento"], cripto.dt.timezone.utc)
        print(f"[{momento:%d/%m/%Y %H:%M} UTC] {m['de']}: {m['texto']}")


# ================================================================ ataques
# Eva é uma usuária legítima (tem certificado) que tenta abusar do sistema. Quando o cenário
# precisa de privilégios que ela não teria (ler ou alterar os dados do servidor), o comando
# usa o volume do servidor montado em /invadido/servidor, simulando um servidor invadido.
# Alice e Bruno participam como vítimas: o cenário pede as senhas deles só para simular os
# envios e recebimentos legítimos.

def passo(quem: str, texto: str):
    print(f"  [{quem}] {texto}")


def exigir_invasao():
    if not (INVADIDO / "diretorio").is_dir():
        raise Erro(f"volume do servidor não montado em {INVADIDO} (necessário para simular a invasão)")


def arquivo_envelope(destinatario: str, msg_id: str) -> Path:
    return INVADIDO / "caixas" / destinatario / f"{msg_id}.json"


def conectar_sem_cliente_confiavel(ctx) -> tuple:
    """Tenta GET /diretorio. Devolve (aceito, descrição)."""
    try:
        status, resp = requisicao(ctx, "GET", "/diretorio")
    except (ssl.SSLError, ConnectionError, OSError) as e:
        return False, f"conexão recusada pelo proxy ({e.__class__.__name__})"
    if status == 200:
        return True, "o proxy aceitou a conexão"
    return False, f"proxy recusou ({status}): {resp.get('erro')}"


def ataque_sem_certificado(eva: str):
    passo(eva, "conecta-se ao proxy sem apresentar certificado de cliente")
    aceito, info = conectar_sem_cliente_confiavel(criar_contexto_tls())
    return not aceito, info


def ataque_ac_falsa(eva: str):
    passo(eva, "cria a própria AC (com o mesmo nome da AC do projeto) e um certificado CN=alice")
    agora = cripto.agora()
    validade = (agora - cripto.dt.timedelta(minutes=5), agora + cripto.dt.timedelta(days=30))
    chave_ac = ec.generate_private_key(ec.SECP256R1())
    nome_ac = carregar_pki()[0].subject  # copia o nome da AC verdadeira: nome igual não basta
    cert_ac = (x509.CertificateBuilder().subject_name(nome_ac).issuer_name(nome_ac)
               .public_key(chave_ac.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(validade[0]).not_valid_after(validade[1])
               .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
               .sign(chave_ac, hashes.SHA256()))
    chave = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "alice")]))
            .issuer_name(nome_ac).public_key(chave.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(validade[0]).not_valid_after(validade[1])
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(chave_ac, hashes.SHA256()))
    cadeia = cert.public_bytes(serialization.Encoding.PEM) + cert_ac.public_bytes(serialization.Encoding.PEM)
    passo(eva, "conecta-se apresentando o certificado falso de alice")
    aceito, info = conectar_sem_cliente_confiavel(criar_contexto_tls(cadeia, chave))
    return not aceito, info


def ataque_publicar_como_bruno(eva: str):
    cofre = abrir_cofre(eva, ler_senha(eva))
    passo(eva, "publica, com o próprio certificado, um pacote de chaves com o identificador 'bruno'")
    pacote = cripto.montar_pacote("bruno", cripto.chaves_do_cofre(cofre["chaves"]), cofre["certificado"])
    status, resp = Conexao(eva, cofre).pedir("PUT", "/diretorio/bruno", pacote)
    if status == 200:
        return False, "o servidor aceitou o pacote falso"
    return True, f"servidor recusou ({status}): {resp.get('erro')}"


def ataque_ler_servidor(eva: str):
    exigir_invasao()
    marcador = f"Laudo sigiloso {os.urandom(4).hex()}"
    passo("alice", f'envia a bruno: "{marcador}"')
    msg_id = enviar_mensagem("alice", "bruno", marcador)

    passo(eva, "servidor invadido: lê todos os arquivos guardados pelo servidor")
    arquivos = [p for p in INVADIDO.rglob("*") if p.is_file()]
    com_texto = [p for p in arquivos if marcador.encode() in p.read_bytes()]
    env = json.loads(arquivo_envelope("bruno", msg_id).read_text())
    passo(eva, f"{len(arquivos)} arquivos lidos; o envelope da alice contém: cifrado={env['cifrado'][:40]}...")

    passo(eva, "tenta decifrar os envelopes de bruno com a própria chave X25519")
    x_eva = cripto.chaves_do_cofre(abrir_cofre(eva, ler_senha(eva))["chaves"])["x25519"]
    decifrados = 0
    envelopes = list((INVADIDO / "caixas" / "bruno").glob("*.json"))
    for caminho in envelopes:
        e = json.loads(caminho.read_text())
        c = e["cabecalho"]
        try:
            segredo = x_eva.exchange(x25519.X25519PublicKey.from_public_bytes(cripto.b64d(c["efemera_pub"])))
            chave = cripto._derivar_chave_mensagem(segredo, cripto.b64d(c["sal"]), c["de"], c["para"])
            cripto.AESGCM(chave).decrypt(cripto.b64d(e["nonce"]), cripto.b64d(e["cifrado"]), cripto.canonico(c))
            decifrados += 1
        except Exception:
            pass
    if com_texto or decifrados:
        return False, f"texto encontrado em {len(com_texto)} arquivos; {decifrados} envelopes decifrados"
    return True, (f"nenhum texto legível em {len(arquivos)} arquivos; "
                  f"0 de {len(envelopes)} envelopes decifrados com a chave de {eva}")


def ataque_adulterar(eva: str):
    exigir_invasao()
    passo("alice", 'envia duas mensagens a bruno: "Resultado: negativo" e "Retorno em 30 dias"')
    id_cifrado = enviar_mensagem("alice", "bruno", "Resultado: negativo")
    id_cabecalho = enviar_mensagem("alice", "bruno", "Retorno em 30 dias")

    passo(eva, "servidor invadido: inverte um bit do texto cifrado da primeira mensagem")
    caminho = arquivo_envelope("bruno", id_cifrado)
    env = json.loads(caminho.read_text())
    dados = bytearray(cripto.b64d(env["cifrado"]))
    dados[len(dados) // 2] ^= 0x01
    env["cifrado"] = cripto.b64e(bytes(dados))
    caminho.write_text(json.dumps(env))

    passo(eva, "servidor invadido: altera o cabeçalho da segunda (momento + 1 segundo)")
    caminho = arquivo_envelope("bruno", id_cabecalho)
    env = json.loads(caminho.read_text())
    env["cabecalho"]["momento"] += 1
    caminho.write_text(json.dumps(env))

    passo("bruno", "executa receber")
    res = receber_mensagens("bruno")
    r1, r2 = res.get(id_cifrado, (True, "?")), res.get(id_cabecalho, (True, "?"))
    if r1[0] or r2[0]:
        return False, "Bruno aceitou um envelope adulterado"
    return True, f"Bruno recusou os dois: cifrado alterado -> {r1[1]}; cabeçalho alterado -> {r2[1]}"


def ataque_redirecionar(eva: str):
    exigir_invasao()
    passo("alice", "envia duas mensagens a bruno")
    id_intacto = enviar_mensagem("alice", "bruno", "Paciente 4471: iniciar medicação")
    id_trocado = enviar_mensagem("alice", "bruno", "Paciente 4471: suspender medicação")

    caixa_eva = INVADIDO / "caixas" / eva
    caixa_eva.mkdir(parents=True, exist_ok=True)
    passo(eva, "servidor invadido: move a primeira para a própria caixa, sem alterar nada")
    arquivo_envelope("bruno", id_intacto).replace(caixa_eva / f"{id_intacto}.json")
    passo(eva, "servidor invadido: move a segunda e troca o destinatário do cabeçalho para 'eva'")
    env = json.loads(arquivo_envelope("bruno", id_trocado).read_text())
    arquivo_envelope("bruno", id_trocado).unlink()
    env["cabecalho"]["para"] = eva
    (caixa_eva / f"{id_trocado}.json").write_text(json.dumps(env))

    passo(eva, "executa receber para tentar ler as mensagens desviadas")
    res = receber_mensagens(eva)
    r1, r2 = res.get(id_intacto, (True, "?")), res.get(id_trocado, (True, "?"))
    if r1[0] or r2[0]:
        return False, "Eva leu uma mensagem destinada a Bruno"
    return True, f"envelope intacto -> {r1[1]}; destinatário trocado -> {r2[1]}"


def ataque_repetir(eva: str):
    exigir_invasao()
    passo("alice", 'envia a bruno: "Autorizo a transferência do paciente"')
    msg_id = enviar_mensagem("alice", "bruno", "Autorizo a transferência do paciente")
    passo(eva, "servidor invadido: guarda uma cópia do envelope antes da entrega")
    copia = arquivo_envelope("bruno", msg_id).read_bytes()

    passo("bruno", "executa receber (entrega legítima)")
    primeira = receber_mensagens("bruno").get(msg_id, (False, "?"))
    if not primeira[0]:
        return False, f"a entrega legítima falhou ({primeira[1]}); cenário inválido"

    passo(eva, "servidor invadido: devolve a mesma cópia à caixa de bruno")
    arquivo_envelope("bruno", msg_id).write_bytes(copia)
    passo("bruno", "executa receber de novo")
    segunda = receber_mensagens("bruno").get(msg_id, (True, "?"))
    if segunda[0]:
        return False, "Bruno aceitou a mesma mensagem duas vezes"
    return True, f"Bruno recusou a cópia: {segunda[1]}"


def ataque_falsificar(eva: str):
    exigir_invasao()
    cofre = abrir_cofre(eva, ler_senha(eva))
    conexao = Conexao(eva, cofre)
    _, chaves_bruno = obter_pacote_validado(conexao, "bruno")
    chaves_eva = cripto.chaves_do_cofre(cofre["chaves"])
    passo(eva, "monta um envelope com remetente 'alice', assinado com a chave Ed25519 de eva")
    env = cripto.cifrar_mensagem("alice", "bruno", "Aqui é a Alice: envie o prontuário para a eva",
                                 chaves_eva["ed25519"], chaves_bruno["x25519"])
    msg_id = env["cabecalho"]["id"]

    passo(eva, "tenta enviar pela API")
    status, resp = conexao.pedir("POST", "/mensagens", env)
    if status == 201:
        return False, "o servidor aceitou um envelope com remetente falso"
    passo("servidor", f"recusou ({status}): {resp.get('erro')}")

    passo(eva, "servidor invadido: grava o envelope direto na caixa de bruno")
    caminho = arquivo_envelope("bruno", msg_id)
    caminho.parent.mkdir(parents=True, exist_ok=True)
    caminho.write_text(json.dumps(env))
    passo("bruno", "executa receber")
    res = receber_mensagens("bruno").get(msg_id, (True, "?"))
    if res[0]:
        return False, "Bruno aceitou a mensagem falsificada"
    return True, f"servidor recusou pela API e Bruno recusou: {res[1]}"


def ataque_trocar_chave(eva: str):
    exigir_invasao()
    passo("alice", "envia uma mensagem a bruno (a chave de bruno fica fixada no cliente de alice)")
    enviar_mensagem("alice", "bruno", "Mensagem antes da troca de chaves")

    cofre = abrir_cofre(eva, ler_senha(eva))
    pacote_falso = cripto.montar_pacote("bruno", cripto.chaves_do_cofre(cofre["chaves"]), cofre["certificado"])
    caminho = INVADIDO / "diretorio" / "bruno.json"
    original = caminho.read_bytes()
    passo(eva, "servidor invadido: troca o pacote de bruno por um pacote com as chaves de eva")
    caminho.write_text(json.dumps(pacote_falso))
    try:
        passo("alice", "tenta enviar outra mensagem a bruno")
        try:
            enviar_mensagem("alice", "bruno", "Mensagem depois da troca de chaves")
        except Erro as e:
            return True, f"cliente de alice alertou e recusou o envio: {e}"
        return False, "alice cifrou a mensagem com as chaves de eva"
    finally:
        caminho.write_bytes(original)  # desfaz a troca para não afetar os outros cenários
        passo(eva, "(o pacote original de bruno foi restaurado ao fim do cenário)")


def ataque_revogado(eva: str):
    cofre = abrir_cofre(eva, ler_senha(eva))
    passo(eva, "tenta conectar-se com o próprio certificado")
    try:
        status, resp = Conexao(eva, cofre).pedir("GET", "/diretorio")
    except (ssl.SSLError, ConnectionError, OSError) as e:
        return True, f"conexão recusada pela LCR ({e.__class__.__name__})"
    if status == 200:
        return False, ("conexão aceita: o certificado de eva ainda não foi revogado "
                       "(rode revogar.sh eva e nginx -s reload antes deste cenário)")
    return True, f"proxy recusou pela LCR ({status}): {resp.get('erro')}"


ATAQUES = {
    "sem-certificado": ("conecta-se ao proxy sem certificado de cliente", ataque_sem_certificado),
    "ac-falsa": ("cria a própria AC e um certificado com o nome alice", ataque_ac_falsa),
    "publicar-como-bruno": ("publica um pacote de chaves com o identificador bruno", ataque_publicar_como_bruno),
    "ler-servidor": ("lê os envelopes armazenados no servidor", ataque_ler_servidor),
    "adulterar": ("altera um byte do cifrado e do cabeçalho de envelopes de alice", ataque_adulterar),
    "redirecionar": ("desvia envelopes de bruno para a própria caixa", ataque_redirecionar),
    "repetir": ("reenvia a bruno um envelope legítimo já entregue", ataque_repetir),
    "falsificar": ("envia a bruno uma mensagem como alice, assinada com a chave de eva", ataque_falsificar),
    "trocar-chave": ("troca no servidor o pacote de bruno por um com as chaves de eva", ataque_trocar_chave),
    "revogado": ("tenta conectar-se depois de ter o certificado revogado", ataque_revogado),
}


def executar_ataque(eva: str, cenario: str) -> bool:
    descricao, funcao = ATAQUES[cenario]
    print(f"\n=== Cenário {cenario}: {eva} {descricao}")
    try:
        bloqueado, motivo = funcao(eva)
    except Erro as e:
        bloqueado, motivo = False, f"cenário não pôde ser executado: {e}"
    resultado = "BLOQUEADO" if bloqueado else "FALHOU"
    print(f"[ataque {cenario}] {resultado} — {motivo}")
    return bloqueado


def cmd_atacar(args):
    eva = exigir_usuario(args)
    if args.cenario == "todos":
        # 'revogado' fica de fora: depende de a AC revogar o certificado de eva antes.
        cenarios = [c for c in ATAQUES if c != "revogado"]
    else:
        cenarios = [args.cenario]
    # As senhas são pedidas uma única vez, no início. Alice e Bruno são as vítimas: as senhas
    # deles servem só para simular os envios e recebimentos legítimos dos cenários.
    if any(c not in ("sem-certificado", "ac-falsa") for c in cenarios):
        ler_senha(eva, papel="atacante")
    if any(c not in ("sem-certificado", "ac-falsa", "publicar-como-bruno", "revogado") for c in cenarios):
        ler_senha("alice", papel="vítima, para simular os envios legítimos")
        ler_senha("bruno", papel="vítima, para simular os recebimentos legítimos")
    bloqueados = sum(executar_ataque(eva, c) for c in cenarios)
    if len(cenarios) > 1:
        print(f"\n{bloqueados} de {len(cenarios)} ataques bloqueados.")
        print("Para o cenário 'revogado': revogue o certificado de eva na AC, recarregue o nginx e rode "
              "'atacar revogado'.")
    return 0 if bloqueados == len(cenarios) else 1


# ------------------------------------------------------------------ main

def exigir_usuario(args) -> str:
    if not args.usuario:
        raise Erro("informe o usuário com -u (ex.: -u alice)")
    pasta_usuario(args.usuario)
    return args.usuario


def main(argv=None):
    p = argparse.ArgumentParser(prog="mensageiro.py", description="Mensageiro seguro — Rede Cerrado Saúde")
    p.add_argument("-u", "--usuario", help="usuário que executa o comando")
    sub = p.add_subparsers(dest="comando", required=True)

    s = sub.add_parser("registrar", help="gera as chaves do usuário e o pedido de certificado")
    s.add_argument("usuario_alvo", metavar="usuario")
    s.set_defaults(func=cmd_registrar)

    s = sub.add_parser("publicar", help="publica o pacote de chaves públicas no servidor")
    s.add_argument("usuario_alvo", metavar="usuario")
    s.set_defaults(func=cmd_publicar)

    s = sub.add_parser("diretorio", help="lista os usuários publicados")
    s.set_defaults(func=cmd_diretorio)

    s = sub.add_parser("enviar", help="envia uma mensagem cifrada de ponta a ponta")
    s.add_argument("destinatario")
    s.add_argument("texto")
    s.add_argument("--aceitar-nova-chave", action="store_true",
                   help="confirma, sem perguntar, uma chave do destinatário diferente da fixada")
    s.set_defaults(func=cmd_enviar)

    s = sub.add_parser("receber", help="baixa, verifica e decifra as mensagens pendentes")
    s.set_defaults(func=cmd_receber)

    s = sub.add_parser("historico", help="mostra as mensagens já recebidas (guardadas no cofre cifrado)")
    s.set_defaults(func=cmd_historico)

    s = sub.add_parser("atacar", help="executa um cenário de ataque da Eva")
    s.add_argument("cenario", choices=list(ATAQUES) + ["todos"])
    s.set_defaults(func=cmd_atacar)

    args = p.parse_args(argv)
    try:
        return args.func(args) or 0
    except Erro as e:
        print(f"ERRO: {e}", file=sys.stderr)
        return 1
    except (ConnectionError, ssl.SSLError, OSError) as e:
        print(f"ERRO: conexão recusada ({e.__class__.__name__}: {e})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())