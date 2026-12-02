"""Funções criptográficas do mensageiro.

Nenhum algoritmo é implementado à mão: tudo usa a biblioteca `cryptography`.
"""
import base64
import datetime as dt
import hashlib
import json
import os

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PROTOCOLO = "mensageiro-v1"
ORGANIZACAO = "Rede Cerrado Saude"

# scrypt: parâmetros exigidos pelo enunciado
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**15, 8, 1
TAM_SAL = 16
TAM_NONCE = 12


class SenhaIncorreta(Exception):
    """Senha errada, arquivo ausente ou corrompido: o usuário vê a mesma mensagem."""


class ErroValidacao(Exception):
    """Pacote ou certificado de outro usuário não passou na validação."""


# ---------------------------------------------------------------- utilidades

def b64e(dados: bytes) -> str:
    return base64.b64encode(dados).decode()


def b64d(texto: str) -> bytes:
    return base64.b64decode(texto, validate=True)


def canonico(obj) -> bytes:
    """Serialização determinística (mesmos bytes para o mesmo conteúdo), usada em assinaturas."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def agora() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


# ------------------------------------------------- arquivo de chaves (cofre)

def _chave_da_senha(senha: str, sal: bytes) -> bytes:
    kdf = Scrypt(salt=sal, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(senha.encode())


def cifrar_cofre(conteudo: dict, senha: str, usuario: str) -> bytes:
    """Formato: sal (16) || nonce (12) || AES-256-GCM(conteúdo). O usuário entra como AAD.

    Não há cabeçalho nem nomes de campos em texto claro: o arquivo inteiro é ilegível.
    """
    sal = os.urandom(TAM_SAL)
    nonce = os.urandom(TAM_NONCE)
    chave = _chave_da_senha(senha, sal)
    cifrado = AESGCM(chave).encrypt(nonce, canonico(conteudo), usuario.encode())
    return sal + nonce + cifrado


def decifrar_cofre(dados: bytes, senha: str, usuario: str) -> dict:
    if len(dados) < TAM_SAL + TAM_NONCE + 16:
        raise SenhaIncorreta()
    sal, nonce, cifrado = dados[:TAM_SAL], dados[TAM_SAL:TAM_SAL + TAM_NONCE], dados[TAM_SAL + TAM_NONCE:]
    chave = _chave_da_senha(senha, sal)
    try:
        texto = AESGCM(chave).decrypt(nonce, cifrado, usuario.encode())
    except InvalidTag:
        # Senha errada, arquivo adulterado ou de outro usuário: a causa não é revelada.
        raise SenhaIncorreta() from None
    return json.loads(texto)


# --------------------------------------------------------- chaves do usuário

def gerar_chaves() -> dict:
    """Os três pares do usuário: P-256 (certificado/mTLS), Ed25519 (assinatura), X25519 (troca de chaves)."""
    return {
        "p256": ec.generate_private_key(ec.SECP256R1()),
        "ed25519": ed25519.Ed25519PrivateKey.generate(),
        "x25519": x25519.X25519PrivateKey.generate(),
    }


def chaves_para_cofre(chaves: dict) -> dict:
    raw = dict(encoding=serialization.Encoding.Raw, format=serialization.PrivateFormat.Raw,
               encryption_algorithm=serialization.NoEncryption())
    return {
        "p256": chaves["p256"].private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()).decode(),
        "ed25519": b64e(chaves["ed25519"].private_bytes(**raw)),
        "x25519": b64e(chaves["x25519"].private_bytes(**raw)),
    }


def chaves_do_cofre(dados: dict) -> dict:
    return {
        "p256": serialization.load_pem_private_key(dados["p256"].encode(), password=None),
        "ed25519": ed25519.Ed25519PrivateKey.from_private_bytes(b64d(dados["ed25519"])),
        "x25519": x25519.X25519PrivateKey.from_private_bytes(b64d(dados["x25519"])),
    }


def pub_raw(chave_publica) -> bytes:
    return chave_publica.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def gerar_csr(chave_p256, usuario: str) -> bytes:
    """CSR assinado com a chave P-256: só a chave pública e a prova de posse vão para a AC."""
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([
               x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORGANIZACAO),
               x509.NameAttribute(NameOID.COMMON_NAME, usuario),
           ]))
           .sign(chave_p256, hashes.SHA256()))
    return csr.public_bytes(serialization.Encoding.PEM)


def mesma_chave_publica(cert: x509.Certificate, chave_privada) -> bool:
    fmt = dict(encoding=serialization.Encoding.DER, format=serialization.PublicFormat.SubjectPublicKeyInfo)
    return cert.public_key().public_bytes(**fmt) == chave_privada.public_key().public_bytes(**fmt)


# ------------------------------------------------- validação de certificados

def _cn(nome: x509.Name) -> str:
    attrs = nome.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else ""


def _dentro_da_validade(cert: x509.Certificate, momento: dt.datetime) -> bool:
    return cert.not_valid_before_utc <= momento <= cert.not_valid_after_utc


def _conferir_lcr(lcr: x509.CertificateRevocationList, emissor: x509.Certificate,
                  cert: x509.Certificate, momento: dt.datetime, nome: str):
    if lcr.issuer != emissor.subject or not lcr.is_signature_valid(emissor.public_key()):
        raise ErroValidacao(f"LCR de {nome} inválida")
    if lcr.next_update_utc is not None and lcr.next_update_utc < momento:
        raise ErroValidacao(f"LCR de {nome} vencida")
    if lcr.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:
        raise ErroValidacao("certificado revogado")


def validar_certificado_usuario(cert: x509.Certificate, usuario: str, raiz: x509.Certificate,
                                intermediaria: x509.Certificate,
                                lcr_raiz: x509.CertificateRevocationList,
                                lcr_inter: x509.CertificateRevocationList):
    """Cadeia raiz -> intermediária -> usuário, validade, LCR, nome comum e uso clientAuth."""
    momento = agora()
    try:
        intermediaria.verify_directly_issued_by(raiz)
        cert.verify_directly_issued_by(intermediaria)
    except (InvalidSignature, ValueError, TypeError):
        raise ErroValidacao("cadeia do certificado não leva à AC raiz do projeto") from None

    for c, nome in ((raiz, "AC raiz"), (intermediaria, "AC intermediária"), (cert, "usuário")):
        if not _dentro_da_validade(c, momento):
            raise ErroValidacao(f"certificado ({nome}) fora da validade")

    bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    if bc.ca:
        raise ErroValidacao("certificado de usuário marcado como AC")
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        raise ErroValidacao("certificado sem uso clientAuth") from None
    if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
        raise ErroValidacao("certificado sem uso clientAuth")
    if _cn(cert.subject) != usuario:
        raise ErroValidacao(f"nome comum do certificado não é '{usuario}'")

    _conferir_lcr(lcr_raiz, raiz, intermediaria, momento, "AC raiz")
    _conferir_lcr(lcr_inter, intermediaria, cert, momento, "AC intermediária")


# -------------------------------------------------------- pacote de chaves

def _mensagem_vinculo(usuario: str, ed_pub: str, x_pub: str) -> bytes:
    return canonico({"contexto": f"{PROTOCOLO}|vinculo", "id": usuario,
                     "ed25519_pub": ed_pub, "x25519_pub": x_pub})


def montar_pacote(usuario: str, chaves: dict, cert_pem: str) -> dict:
    """Pacote público: identificador, chaves públicas, certificado e data, assinado com Ed25519.

    O campo `vinculo` é uma assinatura ECDSA (chave do certificado) sobre as chaves Ed25519 e
    X25519: prova que o dono do certificado é quem publicou essas chaves.
    """
    ed_pub = b64e(pub_raw(chaves["ed25519"].public_key()))
    x_pub = b64e(pub_raw(chaves["x25519"].public_key()))
    vinculo = chaves["p256"].sign(_mensagem_vinculo(usuario, ed_pub, x_pub), ec.ECDSA(hashes.SHA256()))
    pacote = {
        "id": usuario,
        "ed25519_pub": ed_pub,
        "x25519_pub": x_pub,
        "certificado": cert_pem,
        "publicado_em": agora().isoformat(timespec="seconds"),
        "vinculo": b64e(vinculo),
    }
    pacote["assinatura"] = b64e(chaves["ed25519"].sign(canonico(pacote)))
    return pacote


def validar_pacote(pacote: dict, usuario: str, raiz, intermediaria, lcr_raiz, lcr_inter) -> dict:
    """Valida o pacote de outro usuário sem confiar no servidor. Devolve as chaves públicas."""
    campos = {"id", "ed25519_pub", "x25519_pub", "certificado", "publicado_em", "vinculo", "assinatura"}
    if not isinstance(pacote, dict) or set(pacote) != campos:
        raise ErroValidacao("pacote de chaves malformado")
    if pacote["id"] != usuario:
        raise ErroValidacao("identificador do pacote não confere")
    try:
        cert = x509.load_pem_x509_certificate(pacote["certificado"].encode())
        ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(b64d(pacote["ed25519_pub"]))
        x_pub = x25519.X25519PublicKey.from_public_bytes(b64d(pacote["x25519_pub"]))
        vinculo = b64d(pacote["vinculo"])
        assinatura = b64d(pacote["assinatura"])
    except (ValueError, TypeError):
        raise ErroValidacao("pacote de chaves malformado") from None

    validar_certificado_usuario(cert, usuario, raiz, intermediaria, lcr_raiz, lcr_inter)
    try:
        cert.public_key().verify(vinculo, _mensagem_vinculo(usuario, pacote["ed25519_pub"],
                                                            pacote["x25519_pub"]), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise ErroValidacao("chaves não vinculadas ao certificado") from None
    corpo = {k: v for k, v in pacote.items() if k != "assinatura"}
    try:
        ed_pub.verify(assinatura, canonico(corpo))
    except InvalidSignature:
        raise ErroValidacao("assinatura do pacote inválida") from None
    return {"cert": cert, "ed25519": ed_pub, "x25519": x_pub}


def impressao_digital(pacote: dict) -> str:
    """SHA-256 das chaves públicas Ed25519 e X25519 (usada para fixar a chave no primeiro uso)."""
    return hashlib.sha256(b64d(pacote["ed25519_pub"]) + b64d(pacote["x25519_pub"])).hexdigest()


# ------------------------------------------------ envelope (Etapas 5 e 6)

def _info_hkdf(de: str, para: str) -> bytes:
    """Contexto da HKDF: a chave derivada só vale para este protocolo e este par remetente/destinatário."""
    return f"{PROTOCOLO}|{de}|{para}".encode()


def _derivar_chave_mensagem(segredo: bytes, sal: bytes, de: str, para: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=sal, info=_info_hkdf(de, para)).derive(segredo)


def _dados_assinados(cabecalho_bytes: bytes, nonce: bytes, cifrado: bytes) -> bytes:
    """cabecalho || nonce || cifrado. O tamanho do cabeçalho vai na frente para que não haja
    duas formas de dividir os mesmos bytes."""
    return len(cabecalho_bytes).to_bytes(4, "big") + cabecalho_bytes + nonce + cifrado


def cifrar_mensagem(de: str, para: str, texto: str, ed_remetente: ed25519.Ed25519PrivateKey,
                    x_pub_destinatario: x25519.X25519PublicKey) -> dict:
    """Monta o envelope da Etapa 5 (passos 3 a 8)."""
    # 3. Chave efêmera: um par X25519 novo só para esta mensagem.
    efemera = x25519.X25519PrivateKey.generate()
    # 4. Segredo compartilhado: efêmera (privada) x X25519 do destinatário (pública).
    segredo = efemera.exchange(x_pub_destinatario)
    # 5. Chave da mensagem: HKDF-SHA256 com sal aleatório e info "mensageiro-v1|de|para".
    sal = os.urandom(16)
    chave = _derivar_chave_mensagem(segredo, sal, de, para)
    # 6. Cabeçalho: vai em claro, mas autenticado (AAD) e assinado.
    cabecalho = {
        "versao": PROTOCOLO,
        "de": de,
        "para": para,
        "id": os.urandom(16).hex(),
        "momento": int(agora().timestamp()),
        "efemera_pub": b64e(pub_raw(efemera.public_key())),
        "sal": b64e(sal),
    }
    cabecalho_bytes = canonico(cabecalho)
    # 7. Cifragem: AES-256-GCM, nonce aleatório de 12 bytes, cabeçalho como AAD.
    nonce = os.urandom(TAM_NONCE)
    cifrado = AESGCM(chave).encrypt(nonce, texto.encode(), cabecalho_bytes)
    # 8. Assinatura Ed25519 sobre cabeçalho, nonce e texto cifrado.
    assinatura = ed_remetente.sign(_dados_assinados(cabecalho_bytes, nonce, cifrado))
    # A chave efêmera privada, o segredo e a chave da mensagem não saem desta função.
    del efemera, segredo, chave
    return {"cabecalho": cabecalho, "nonce": b64e(nonce), "cifrado": b64e(cifrado), "assinatura": b64e(assinatura)}


class EnvelopeRecusado(Exception):
    """Envelope descartado no recebimento; a mensagem traz o motivo para o usuário."""


JANELA_FUTURO = 5 * 60            # até 5 minutos no futuro (relógios dessincronizados)
JANELA_PASSADO = 7 * 24 * 3600    # até 7 dias no passado
CAMPOS_ENVELOPE = {"cabecalho", "nonce", "cifrado", "assinatura"}
CAMPOS_CABECALHO = {"versao", "de", "para", "id", "momento", "efemera_pub", "sal"}


def abrir_envelope(envelope: dict, usuario: str, x_destinatario: x25519.X25519PrivateKey,
                   chave_do_remetente, ja_recebidos: set) -> str:
    """Executa as 6 verificações da Etapa 6, nesta ordem, e só então devolve o texto.

    `chave_do_remetente(de)` faz a verificação 2 (pacote válido e chave fixada) e devolve a
    chave pública Ed25519 do remetente, ou levanta EnvelopeRecusado.
    """
    try:
        if not isinstance(envelope, dict) or set(envelope) != CAMPOS_ENVELOPE:
            raise ValueError
        cab = envelope["cabecalho"]
        if not isinstance(cab, dict) or set(cab) != CAMPOS_CABECALHO or cab["versao"] != PROTOCOLO:
            raise ValueError
        de, para, momento = str(cab["de"]), str(cab["para"]), int(cab["momento"])
        cabecalho_bytes = canonico(cab)
        nonce = b64d(envelope["nonce"])
        cifrado = b64d(envelope["cifrado"])
        assinatura = b64d(envelope["assinatura"])
        efemera_pub = x25519.X25519PublicKey.from_public_bytes(b64d(cab["efemera_pub"]))
        sal = b64d(cab["sal"])
        if len(nonce) != TAM_NONCE:
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise EnvelopeRecusado("envelope malformado") from None

    # 1. O destinatário do cabeçalho é o próprio usuário (impede envelope redirecionado).
    if para != usuario:
        raise EnvelopeRecusado("destinatário não confere")

    # 2. Pacote do remetente válido: cadeia, validade, LCR e chave fixada.
    ed_remetente = chave_do_remetente(de)

    # 3. Assinatura Ed25519 sobre cabeçalho, nonce e cifrado (impede falsificação e adulteração).
    try:
        ed_remetente.verify(assinatura, _dados_assinados(cabecalho_bytes, nonce, cifrado))
    except InvalidSignature:
        raise EnvelopeRecusado("assinatura inválida") from None

    # 4. Carimbo de tempo dentro da janela (impede reapresentar mensagens antigas).
    agora_ts = int(agora().timestamp())
    if not (agora_ts - JANELA_PASSADO <= momento <= agora_ts + JANELA_FUTURO):
        raise EnvelopeRecusado("carimbo de tempo fora da janela aceitável")

    # 5. Identificador ainda não recebido (impede repetição).
    if cab["id"] in ja_recebidos:
        raise EnvelopeRecusado("mensagem repetida")

    # 6. Decifragem AES-GCM com o cabeçalho como AAD (detecta adulteração do cifrado ou do cabeçalho).
    segredo = x_destinatario.exchange(efemera_pub)
    chave = _derivar_chave_mensagem(segredo, sal, de, para)
    try:
        texto = AESGCM(chave).decrypt(nonce, cifrado, cabecalho_bytes)
    except InvalidTag:
        raise EnvelopeRecusado("falha na decifragem (conteúdo adulterado)") from None
    finally:
        del segredo, chave  # a chave derivada não é guardada
    return texto.decode()