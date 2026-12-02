"""API do mensageiro. Fica atrás do proxy e só guarda dados públicos ou cifrados."""
import json
import os
import re
from pathlib import Path

from flask import Flask, g, jsonify, request

app = Flask(__name__)

DADOS = Path(os.environ.get("DADOS", "/dados"))
DIRETORIO = DADOS / "diretorio"
ID_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
CAIXAS = DADOS / "caixas"
MSG_ID_RE = re.compile(r"^[0-9a-f]{32}$")
CAMPOS_PACOTE = {"id", "ed25519_pub", "x25519_pub", "certificado", "publicado_em", "vinculo", "assinatura"}
CAMPOS_ENVELOPE = {"cabecalho", "nonce", "cifrado", "assinatura"}
CAMPOS_CABECALHO = {"versao", "de", "para", "id", "momento", "efemera_pub", "sal"}


def erro(status: int, mensagem: str):
    return jsonify(erro=mensagem), status


def extrair_cn(dn: str) -> str:
    """Extrai o nome comum do DN repassado pelo nginx (ex.: 'CN=alice,O=Rede Cerrado Saude')."""
    for parte in dn.split(","):
        chave, _, valor = parte.strip().partition("=")
        if chave == "CN":
            return valor
    return ""


def gravar_json(caminho: Path, dados: dict):
    caminho.parent.mkdir(parents=True, exist_ok=True)
    tmp = caminho.with_suffix(".tmp")
    tmp.write_text(json.dumps(dados, ensure_ascii=False, indent=2))
    os.replace(tmp, caminho)


@app.before_request
def exigir_identidade():
    """Toda operação exige o certificado verificado pelo proxy, exceto o teste de saúde."""
    if request.path == "/saude":
        return None
    if request.headers.get("X-Cliente-Verificado") != "SUCCESS":
        return erro(403, "certificado de cliente não verificado")
    cn = extrair_cn(request.headers.get("X-Cliente-DN", ""))
    if not ID_RE.match(cn):
        return erro(403, "identidade do certificado inválida")
    g.usuario = cn
    return None


@app.get("/saude")
def saude():
    return jsonify(status="ok")


@app.get("/diretorio")
def listar_diretorio():
    nomes = sorted(p.stem for p in DIRETORIO.glob("*.json")) if DIRETORIO.exists() else []
    return jsonify(usuarios=nomes)


@app.get("/diretorio/<usuario>")
def obter_pacote(usuario):
    if not ID_RE.match(usuario):
        return erro(400, "identificador inválido")
    caminho = DIRETORIO / f"{usuario}.json"
    if not caminho.exists():
        return erro(404, "usuário não publicado")
    return jsonify(json.loads(caminho.read_text()))


@app.put("/diretorio/<usuario>")
def publicar_pacote(usuario):
    if not ID_RE.match(usuario):
        return erro(400, "identificador inválido")
    # Regra central da Etapa 4: só o dono do certificado publica no próprio nome.
    if usuario != g.usuario:
        return erro(403, f"o certificado apresentado (CN={g.usuario}) não pode publicar como '{usuario}'")
    pacote = request.get_json(silent=True)
    if not isinstance(pacote, dict) or set(pacote) != CAMPOS_PACOTE:
        return erro(400, "pacote de chaves malformado")
    if pacote["id"] != usuario:
        return erro(403, "o identificador do pacote não confere com o certificado")
    gravar_json(DIRETORIO / f"{usuario}.json", pacote)
    return jsonify(status="publicado", usuario=usuario)


# ------------------------------------------------------- caixas de entrada

@app.post("/mensagens")
def receber_envelope():
    """Guarda o envelope na caixa do destinatário. O servidor não consegue ler o conteúdo."""
    env = request.get_json(silent=True)
    if not isinstance(env, dict) or set(env) != CAMPOS_ENVELOPE:
        return erro(400, "envelope malformado")
    cab = env["cabecalho"]
    if not isinstance(cab, dict) or set(cab) != CAMPOS_CABECALHO:
        return erro(400, "cabeçalho malformado")
    # O remetente declarado no cabeçalho tem de ser o dono do certificado do mTLS.
    if cab["de"] != g.usuario:
        return erro(403, f"o certificado apresentado (CN={g.usuario}) não pode enviar como '{cab['de']}'")
    para = cab["para"]
    if not isinstance(para, str) or not ID_RE.match(para):
        return erro(400, "destinatário inválido")
    if not (DIRETORIO / f"{para}.json").exists():
        return erro(404, "destinatário desconhecido")
    if not isinstance(cab["id"], str) or not MSG_ID_RE.match(cab["id"]):
        return erro(400, "identificador de mensagem inválido")
    destino = CAIXAS / para / f"{cab['id']}.json"
    if destino.exists():
        return erro(409, "identificador de mensagem repetido")
    gravar_json(destino, env)
    return jsonify(status="entregue", id=cab["id"]), 201


@app.get("/mensagens")
def listar_caixa():
    """Cada usuário só baixa a própria caixa de entrada."""
    caixa = CAIXAS / g.usuario
    arquivos = sorted(caixa.glob("*.json"), key=lambda p: p.stat().st_mtime) if caixa.exists() else []
    return jsonify(envelopes=[json.loads(p.read_text()) for p in arquivos])


@app.delete("/mensagens/<msg_id>")
def confirmar_recebimento(msg_id):
    """Confirmação de recebimento: o envelope sai da caixa do próprio usuário."""
    if not MSG_ID_RE.match(msg_id):
        return erro(400, "identificador de mensagem inválido")
    caminho = CAIXAS / g.usuario / f"{msg_id}.json"
    if not caminho.exists():
        return erro(404, "mensagem não encontrada")
    caminho.unlink()
    return jsonify(status="removida", id=msg_id)