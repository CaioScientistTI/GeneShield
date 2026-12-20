#!/usr/bin/env python3
"""GeneShield anti-golpe — verificação educacional de sinais de golpe.

Analisa, só com regras transparentes e sem rede, quatro tipos de entrada
comuns em golpes brasileiros:

  * texto de mensagem (ex.: WhatsApp): urgência, sigilo, impersonação,
    pedido de Pix/código, promessa boa demais, ameaça de bloqueio;
  * URL: encurtador, IP no lugar de domínio, punycode, ``@`` na URL,
    subdomínios demais, domínio parecido com marca conhecida, TLD
    incomum;
  * chave Pix: classifica o tipo (e-mail, telefone, CPF/CNPJ por
    formato, chave aleatória) e sinaliza formatos inválidos — sem
    consultar nenhum serviço externo;
  * texto de QR Pix (payload EMV/BR Code "copia e cola"): lê nome do
    recebedor, cidade, valor e txid quando presentes, confere o CRC e
    sinaliza divergências óbvias.

Saída: score 0–100, semáforo (verde/amarelo/vermelho), sinais com
explicação em português simples e recomendação prática. Verde NUNCA
significa "seguro": significa apenas que nenhum sinal forte foi
encontrado pelas regras — golpe bem feito pode passar.

Somente biblioteca padrão do Python. Protótipo educacional: não é
antivírus, não garante detecção e não substitui a confirmação no app
do banco nem canais oficiais.

Uso:
    python3 scam_shield.py text "Oi mãe, troquei de número..."
    python3 scam_shield.py url "https://exemplo.com.br"
    python3 scam_shield.py pix "pessoa@exemplo.com.br"
    python3 scam_shield.py qr "00020126...6304ABCD"
    (adicione --json para saída em JSON)

Exit codes da análise: 0 = verde, 1 = amarelo, 2 = vermelho.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import unicodedata
import uuid
from dataclasses import dataclass, field
from urllib.parse import urlparse

DISCLAIMER = (
    "Protótipo educacional baseado em regras simples: pode falhar para "
    "os dois lados (falso positivo e falso negativo). Não é antivírus "
    "e não garante detecção de golpe."
)

# Limiares do semáforo (score = soma dos pesos, limitada a 100).
YELLOW_AT = 25
RED_AT = 60


@dataclass
class Signal:
    """Um sinal de risco encontrado, com explicação para leigos."""

    id: str
    family: str  # texto | url | pix | qr
    weight: int
    title: str
    explanation: str


@dataclass
class Analysis:
    kind: str  # texto | url | pix | qr
    signals: list[Signal] = field(default_factory=list)
    details: dict = field(default_factory=dict)

    @property
    def score(self) -> int:
        return min(100, sum(s.weight for s in self.signals))

    @property
    def level(self) -> str:
        if self.score >= RED_AT:
            return "vermelho"
        if self.score >= YELLOW_AT:
            return "amarelo"
        return "verde"

    @property
    def summary(self) -> str:
        if self.level == "vermelho":
            return ("Vários sinais fortes de golpe. Trate como golpe "
                    "até prova em contrário, confirmada fora desta "
                    "conversa.")
        if self.level == "amarelo":
            return ("Há sinais de cautela. Não pague nem clique antes "
                    "de confirmar por um canal que você já conhece.")
        return ("Nenhum sinal forte de golpe foi encontrado pelas "
                "regras. Isso não garante segurança: um golpe bem "
                "feito pode não disparar nenhuma regra.")

    @property
    def recommendation(self) -> str:
        if self.level == "vermelho":
            return ("Não pague, não clique e não passe códigos nem "
                    "senhas. Fale com a pessoa/empresa por um número "
                    "ou app que você já tinha (nunca pelo contato que "
                    "chegou na mensagem). Se já pagou, ligue para o "
                    "banco imediatamente pelo número do cartão/app e "
                    "guarde as provas da conversa.")
        if self.level == "amarelo":
            return ("Pare e confirme por fora: ligue para o número "
                    "conhecido da pessoa ou abra o app oficial do "
                    "banco digitando você mesmo o endereço. Confira "
                    "nome do recebedor e valor antes de confirmar "
                    "qualquer Pix.")
        return ("Mesmo sem sinais fortes, confira no app do banco o "
                "nome de quem vai receber e o valor antes de "
                "confirmar. Na dúvida, confirme por um canal oficial "
                "que você já conhece — verde aqui não garante nada.")

    def add(self, signal: Signal) -> None:
        # Mesmo sinal não conta duas vezes (ex.: URL dentro de texto).
        if all(s.id != signal.id for s in self.signals):
            self.signals.append(signal)

    def merge(self, other: "Analysis") -> None:
        for signal in other.signals:
            self.add(signal)

    def to_dict(self) -> dict:
        return {
            "tipo_analise": self.kind,
            "score": self.score,
            "nivel": self.level,
            "resumo": self.summary,
            "sinais": [
                {
                    "id": s.id,
                    "familia": s.family,
                    "peso": s.weight,
                    "titulo": s.title,
                    "explicacao": s.explanation,
                }
                for s in sorted(self.signals, key=lambda s: -s.weight)
            ],
            "detalhes": self.details,
            "recomendacao": self.recommendation,
            "aviso": DISCLAIMER,
        }


def _normalize(text: str) -> str:
    """Minúsculas sem acentos, para casar regras de texto."""
    decomposed = unicodedata.normalize("NFKD", text.lower())
    return "".join(c for c in decomposed if not unicodedata.combining(c))


# ---------------------------------------------------------------------------
# Texto de mensagem
# ---------------------------------------------------------------------------
# Cada regra: (id, peso, título, explicação, padrão sobre texto normalizado).
# Pesos são uma heurística transparente, não uma probabilidade calibrada:
# sinal isolado fraco não vira vermelho; a combinação é o que importa.

TEXT_RULES: list[tuple[str, int, str, str, re.Pattern[str]]] = [
    (
        "numero_novo", 30, "“Troquei de número”",
        "Clássico golpe do falso familiar: a pessoa diz que trocou de "
        "número para você não estranhar o contato desconhecido. Ligue "
        "para o número antigo que você já tinha.",
        re.compile(r"troquei de numero|numero novo|novo numero|"
                   r"esse e (o )?meu numero|celular novo|"
                   r"quebrou meu celular|perdi meu celular"),
    ),
    (
        "impersonacao_familiar", 20, "Diz ser familiar",
        "Mensagem se apresentando como mãe/pai/filho(a) pedindo ajuda "
        "é roteiro comum de golpe. Confirme pela voz, ligando você.",
        re.compile(r"\bsou eu,? (mae|pai|filho|filha)\b|"
                   r"\boi (mae|pai),? sou eu\b"),
    ),
    (
        "impersonacao_banco", 25, "Diz ser do banco/gerente",
        "Banco não pede senha, código nem Pix por mensagem. Quem se "
        "apresenta como gerente/central de segurança pode estar "
        "imitando o banco.",
        re.compile(r"sou d[oa] (banco|setor|central|suporte|gerente)|"
                   r"gerente do banco|central de seguranca|"
                   r"setor de fraude|atendimento do banco|"
                   r"falo do banco|equipe de seguranca do banco"),
    ),
    (
        "urgencia", 15, "Pressa/urgência",
        "Golpista cria pressa para você não pensar nem confirmar. "
        "Pedido legítimo quase sempre pode esperar uma ligação de "
        "confirmação.",
        re.compile(r"\burgente\b|agora mesmo|imediatamente|so hoje|"
                   r"ultima chance|expira|nas proximas \d+ horas|"
                   r"regularize agora|antes que (bloqueie|expire)"),
    ),
    (
        "sigilo", 20, "Pedido de sigilo",
        "“Não conta pra ninguém” serve para impedir que alguém de "
        "fora perceba o golpe. Pedido honesto não precisa de segredo.",
        re.compile(r"nao conta|nao conte|sigilo|segredo|nao avise|"
                   r"nao fala pra ninguem|fica entre nos"),
    ),
    (
        "pedido_pix", 25, "Pedido de Pix/transferência",
        "A mensagem pede dinheiro via Pix, transferência, depósito "
        "ou boleto. Confira quem recebe no app antes de confirmar — "
        "Pix confirmado é difícil de reverter.",
        re.compile(r"faz(er)? (um )?pix|manda (um )?pix|"
                   r"pix de r\$|transfere|transferencia|deposita|"
                   r"paga (esse|o|este) boleto|chave pix"),
    ),
    (
        "pedido_codigo", 30, "Pedido de código/senha/token",
        "Nenhum banco pede código de verificação, token ou senha. "
        "Quem pede isso quer entrar na sua conta.",
        re.compile(r"codigo de verificacao|codigo que chegou|"
                   r"passa o codigo|me manda o codigo|"
                   r"digite sua senha|informe sua senha|"
                   r"\btoken\b"),
    ),
    (
        "promessa_boa_demais", 25, "Promessa boa demais",
        "Prêmio, sorteio ou retorno garantido sem risco são iscas "
        "clássicas. Se parece bom demais, desconfie.",
        re.compile(r"voce ganhou|ganhou um premio|\bpremio\b|sorteio|"
                   r"retorno garantido|dobre seu dinheiro|"
                   r"lucro garantido|investimento garantido|"
                   r"pix premiado|dinheiro facil"),
    ),
    (
        "ameaca_bloqueio", 20, "Ameaça de bloqueio",
        "“Sua conta será bloqueada” é pressão para você clicar ou "
        "pagar sem verificar. Confira a conta abrindo o app oficial "
        "por conta própria.",
        re.compile(r"conta (sera|foi|vai ser) bloqueada|"
                   r"acesso bloqueado|bloqueio da conta|"
                   r"conta suspensa|suspendemos|regularize|"
                   r"nome (sujo|negativado)"),
    ),
    (
        "pedido_clique", 15, "Pede para clicar em link",
        "Link enviado em mensagem pode levar a página falsa igual à "
        "do banco. Prefira abrir o app/site oficial digitando você.",
        re.compile(r"clique (no|neste|nesse|aqui)|acesse o link|"
                   r"entre no link"),
    ),
]

URL_IN_TEXT = re.compile(r"https?://\S+|www\.\S+", re.IGNORECASE)


def analyze_text(text: str) -> Analysis:
    """Analisa o texto de uma mensagem (e URLs contidas nela)."""
    analysis = Analysis(kind="texto")
    normalized = _normalize(text)
    for rule_id, weight, title, explanation, pattern in TEXT_RULES:
        if pattern.search(normalized):
            analysis.add(Signal(rule_id, "texto", weight, title,
                                explanation))
    for match in URL_IN_TEXT.finditer(text):
        analysis.merge(analyze_url(match.group(0).rstrip(".,)")))
    return analysis


# ---------------------------------------------------------------------------
# URL
# ---------------------------------------------------------------------------

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "rb.gy",
    "cutt.ly", "encurtador.dev", "abre.ai", "shorturl.at",
}

UNCOMMON_TLDS = {
    "xyz", "top", "click", "zip", "mov", "gq", "tk", "cf", "ga",
    "sbs", "rest", "quest", "buzz", "icu", "work",
}

# Marcas frequentemente imitadas -> domínios oficiais conhecidos.
# Lista curta e transparente de propósito; não é um cadastro completo.
BRAND_OFFICIAL = {
    "nubank": {"nubank.com.br"},
    "itau": {"itau.com.br"},
    "bradesco": {"bradesco.com.br"},
    "santander": {"santander.com.br"},
    "caixa": {"caixa.gov.br"},
    "bancodobrasil": {"bb.com.br"},
    "picpay": {"picpay.com"},
    "mercadolivre": {"mercadolivre.com.br"},
    "mercadopago": {"mercadopago.com.br"},
    "correios": {"correios.com.br"},
    "gov": {"gov.br"},
}

# Palavras que, coladas no nome da marca, são típicas de domínio falso.
LOOKALIKE_SUFFIXES = {
    "seguro", "segura", "login", "conta", "atualizacao", "verificar",
    "verificacao", "banco", "pix", "atendimento", "suporte",
    "oficial", "acesso", "online", "app", "central",
}

LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a",
                      "5": "s", "7": "t", "@": "a"})


def _levenshtein(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 3
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1,
                               previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def _lookalike_brand(host: str) -> str | None:
    """Marca imitada no domínio, ou None se oficial/sem imitação."""
    parts = [p for p in re.split(r"[^a-z0-9]+", host) if p]
    for brand, officials in BRAND_OFFICIAL.items():
        if any(host == o or host.endswith("." + o) for o in officials):
            continue
        for part in parts:
            normalized = part.translate(LEET)
            if normalized == brand:
                return brand
            if normalized.startswith(brand):
                rest = normalized[len(brand):]
                if rest in LOOKALIKE_SUFFIXES or rest.isdigit():
                    return brand
            if normalized.endswith(brand) and len(brand) >= 4:
                head = normalized[: -len(brand)]
                if head in LOOKALIKE_SUFFIXES:
                    return brand
            if len(brand) >= 4 and _levenshtein(normalized, brand) == 1:
                return brand
    return None


def analyze_url(url: str) -> Analysis:
    """Analisa uma URL com regras transparentes (sem acessar a rede)."""
    analysis = Analysis(kind="url")
    raw = url.strip()
    parsed = urlparse(raw if "://" in raw else "//" + raw)
    host = (parsed.hostname or "").lower().rstrip(".")
    analysis.details["dominio"] = host or "(não identificado)"

    if parsed.scheme and parsed.scheme != "https":
        analysis.add(Signal(
            "sem_https", "url", 10, "Sem HTTPS",
            "O endereço não usa conexão criptografada (https). Banco "
            "e governo usam https; página de login sem https é "
            "suspeita."))
    if "@" in raw.split("://", 1)[-1].split("/", 1)[0]:
        analysis.add(Signal(
            "arroba_na_url", "url", 25, "“@” no endereço",
            "Tudo antes do @ é ignorado pelo navegador: "
            "“banco.com.br@site-falso.com” abre o site falso. "
            "Golpista usa isso para disfarçar o destino real."))
    if not host:
        analysis.add(Signal(
            "url_ilegivel", "url", 30, "Endereço ilegível",
            "Não deu para identificar o domínio. Não clique sem "
            "confirmar a origem por outro canal."))
        return analysis

    try:
        ipaddress.ip_address(host)
        analysis.add(Signal(
            "ip_no_lugar_de_dominio", "url", 30,
            "Número IP no lugar de domínio",
            "Empresa séria usa nome (ex.: banco.com.br), não um "
            "número IP cru. IP no link é sinal clássico de página "
            "falsa descartável."))
    except ValueError:
        pass

    if host in SHORTENERS or any(host.endswith("." + s)
                                  for s in SHORTENERS):
        analysis.add(Signal(
            "encurtador", "url", 25, "Link encurtado",
            "Encurtador esconde o destino real do link. Você só "
            "descobre para onde vai depois de clicar."))
    if "xn--" in host:
        analysis.add(Signal(
            "punycode", "url", 25, "Domínio em punycode (xn--)",
            "Domínios com “xn--” podem imitar visualmente o nome de "
            "um banco usando letras de outro alfabeto."))
    labels = host.split(".")
    if len(labels) >= 5:
        analysis.add(Signal(
            "muitos_subdominios", "url", 20, "Subdomínios demais",
            "Endereço com muitas partes separadas por ponto tenta "
            "parecer oficial. O que importa é o final do domínio "
            "(ex.: ...exemplo.com.br), não o começo."))
    if host.count("-") >= 3:
        analysis.add(Signal(
            "muitos_hifens", "url", 10, "Hífens demais no domínio",
            "Domínio oficial costuma ser curto. Muitos hífens "
            "(banco-seguro-atualizacao-...) são típicos de página "
            "falsa montada às pressas."))
    tld = labels[-1]
    if tld in UNCOMMON_TLDS:
        analysis.add(Signal(
            "tld_incomum", "url", 20, f"Terminação incomum (.{tld})",
            "Bancos e órgãos brasileiros usam .com.br ou .gov.br. "
            f"Terminação .{tld} é barata e muito usada em golpe."))
    brand = _lookalike_brand(host)
    if brand:
        analysis.add(Signal(
            "dominio_parecido", "url", 40,
            f"Domínio parecido com “{brand}”",
            f"O domínio cita “{brand}”, mas não é o endereço "
            "oficial da marca. Página falsa copia o visual do "
            "banco para roubar senha e dados."))
    else:
        path = _normalize(parsed.path + "?" + parsed.query)
        path_parts = {p for p in re.split(r"[^a-z0-9]+", path) if p}
        for brand_name, officials in BRAND_OFFICIAL.items():
            if brand_name in path_parts and not any(
                    host == o or host.endswith("." + o)
                    for o in officials):
                analysis.add(Signal(
                    "marca_no_caminho", "url", 15,
                    f"Marca “{brand_name}” só no caminho do link",
                    "O nome da marca aparece depois da barra, mas o "
                    "domínio é outro. Quem manda é o domínio, não o "
                    "texto depois dele."))
                break
    return analysis


# ---------------------------------------------------------------------------
# Chave Pix (classificação local, sem rede)
# ---------------------------------------------------------------------------

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")
VALID_DDDS = (
    set(range(11, 20)) | {21, 22, 24, 27, 28} | set(range(31, 36))
    | {37, 38} | set(range(41, 50)) | {51, 53, 54, 55}
    | set(range(61, 70)) | {71, 73, 74, 75, 77, 79}
    | set(range(81, 90)) | set(range(91, 100))
)


def _cpf_valid(digits: str) -> bool:
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    for size in (9, 10):
        total = sum(int(d) * (size + 1 - i)
                    for i, d in enumerate(digits[:size]))
        check = (total * 10) % 11
        if check == 10:
            check = 0
        if check != int(digits[size]):
            return False
    return True


def _cnpj_valid(digits: str) -> bool:
    if len(digits) != 14 or len(set(digits)) == 1:
        return False
    for size in (12, 13):
        weights = list(range(size - 7, 1, -1)) + list(range(9, 1, -1))
        total = sum(int(d) * w for d, w in zip(digits[:size], weights))
        rest = total % 11
        check = 0 if rest < 2 else 11 - rest
        if check != int(digits[size]):
            return False
    return True


def _mask(key: str, kind: str) -> str:
    """Máscara para não ecoar a chave inteira na saída."""
    if kind == "e-mail":
        local, _, domain = key.partition("@")
        return f"{local[:1]}***@{domain}"
    digits = re.sub(r"\D", "", key)
    if kind in ("CPF", "CNPJ", "telefone") and len(digits) >= 2:
        return f"***{digits[-2:]}"
    return key[:8] + "…"


def analyze_pix_key(key: str) -> Analysis:
    """Classifica uma chave Pix e sinaliza formato inválido/suspeito.

    Não consulta nenhum serviço: “formato válido” não prova que a
    chave existe nem que pertence a quem diz ser o dono. A prova real
    é o nome do recebedor que o app do banco mostra antes de confirmar.
    """
    analysis = Analysis(kind="pix")
    raw = key.strip()
    digits = re.sub(r"\D", "", raw)

    def finish(kind: str) -> Analysis:
        analysis.details["tipo_chave"] = kind
        analysis.details["chave_mascarada"] = _mask(raw, kind)
        return analysis

    # Chave aleatória (UUID)
    try:
        parsed_uuid = uuid.UUID(raw)
        if len(raw) == 36:
            if parsed_uuid.version != 4:
                analysis.add(Signal(
                    "uuid_nao_v4", "pix", 10,
                    "Chave aleatória fora do padrão usual",
                    "Chave aleatória do Pix costuma ser um UUID "
                    "versão 4. Confira se copiou a chave inteira."))
            return finish("aleatória (UUID)")
    except ValueError:
        pass

    # E-mail
    if "@" in raw:
        if not EMAIL_RE.match(raw):
            analysis.add(Signal(
                "email_invalido", "pix", 30, "E-mail em formato inválido",
                "O formato não parece um e-mail válido. Confira se "
                "não falta ou sobra caractere."))
            return finish("e-mail (formato inválido)")
        domain = raw.rsplit("@", 1)[-1].lower()
        if _lookalike_brand(domain):
            analysis.add(Signal(
                "email_dominio_parecido", "pix", 35,
                "Domínio do e-mail imita marca conhecida",
                "O domínio do e-mail cita uma marca, mas não é o "
                "domínio oficial dela."))
        if domain.rsplit(".", 1)[-1] in UNCOMMON_TLDS:
            analysis.add(Signal(
                "email_tld_incomum", "pix", 15,
                "E-mail com terminação incomum",
                "Chave Pix de e-mail com terminação rara merece "
                "confirmação extra do nome do recebedor no app."))
        return finish("e-mail")

    # Telefone: +55 DDD número, ou formatado (DD) 9xxxx-xxxx
    phone_like = raw.startswith("+") or bool(
        re.match(r"^\(\d{2}\)\s?\d{4,5}-\d{4}$", raw))
    if phone_like:
        national = digits[2:] if digits.startswith("55") else digits
        if raw.startswith("+") and not digits.startswith("55"):
            analysis.add(Signal(
                "telefone_outro_pais", "pix", 20,
                "Telefone de outro país",
                "Chave Pix de telefone é brasileira (+55). Número "
                "estrangeiro como chave merece desconfiança."))
        elif len(national) not in (10, 11):
            analysis.add(Signal(
                "telefone_invalido", "pix", 30,
                "Telefone em formato inválido",
                "Telefone brasileiro tem DDD + 8 ou 9 dígitos. "
                "Confira a quantidade de números."))
        else:
            ddd = int(national[:2])
            if ddd not in VALID_DDDS:
                analysis.add(Signal(
                    "ddd_invalido", "pix", 20, "DDD inexistente",
                    f"O DDD {ddd} não existe no Brasil. Confira se "
                    "a chave foi copiada corretamente."))
            if len(national) == 11 and national[2] != "9":
                analysis.add(Signal(
                    "celular_sem_9", "pix", 15,
                    "Celular sem o 9 inicial",
                    "Celular brasileiro tem 9 dígitos começando com "
                    "9 depois do DDD."))
        return finish("telefone")

    # CPF / CNPJ por formato + dígitos verificadores (cálculo local)
    if re.fullmatch(r"\d{3}\.\d{3}\.\d{3}-\d{2}|\d{11}", raw):
        if not _cpf_valid(digits):
            analysis.add(Signal(
                "cpf_invalido", "pix", 30, "CPF inválido",
                "Os dígitos verificadores não conferem: esse CPF "
                "não existe nesse formato. Não pague sem confirmar "
                "a chave por outro canal."))
        return finish("CPF")
    if re.fullmatch(r"\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}|\d{14}", raw):
        if not _cnpj_valid(digits):
            analysis.add(Signal(
                "cnpj_invalido", "pix", 30, "CNPJ inválido",
                "Os dígitos verificadores não conferem: esse CNPJ "
                "não existe nesse formato."))
        return finish("CNPJ")

    analysis.add(Signal(
        "formato_nao_reconhecido", "pix", 30,
        "Formato de chave não reconhecido",
        "Não parece e-mail, telefone, CPF, CNPJ nem chave "
        "aleatória. Pode ter sido copiada incompleta ou ser "
        "inventada. Confirme a chave por um canal conhecido."))
    return finish("não reconhecida")


# ---------------------------------------------------------------------------
# QR Pix (payload EMV / BR Code "copia e cola")
# ---------------------------------------------------------------------------

GENERIC_NAMES = {
    "PIX", "PAGAMENTO", "RECEBEDOR", "LOJA", "TESTE",
    "TRANSFERENCIA", "COBRANCA", "EMPRESA", "COMERCIO",
}


def _parse_tlv(payload: str) -> dict[str, str]:
    """Lê campos EMV (id 2 dígitos + tamanho 2 dígitos + valor)."""
    fields: dict[str, str] = {}
    pos = 0
    while pos < len(payload):
        if pos + 4 > len(payload):
            raise ValueError("campo truncado")
        field_id, size_text = payload[pos:pos + 2], payload[pos + 2:pos + 4]
        if not field_id.isdigit() or not size_text.isdigit():
            raise ValueError("id/tamanho não numérico")
        size = int(size_text)
        value = payload[pos + 4:pos + 4 + size]
        if len(value) != size:
            raise ValueError("valor truncado")
        fields[field_id] = value
        pos += 4 + size
    return fields


def _crc16(payload: str) -> str:
    """CRC16-CCITT (0xFFFF) usado no campo 63 do BR Code."""
    crc = 0xFFFF
    for byte in payload.encode("ascii", "ignore"):
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 \
                else (crc << 1) & 0xFFFF
    return f"{crc:04X}"


def analyze_qr_payload(payload: str) -> Analysis:
    """Analisa o texto de um QR Pix (copia e cola). Nunca quebra:
    payload ilegível vira sinal de cautela, não exceção."""
    analysis = Analysis(kind="qr")
    raw = payload.strip()
    try:
        fields = _parse_tlv(raw)
        if "26" not in fields and "27" not in fields:
            raise ValueError("sem conta do recebedor (campo 26)")
    except ValueError:
        analysis.add(Signal(
            "parse_falhou", "qr", 35, "Não consegui ler o código",
            "O texto não segue o formato esperado de um QR Pix "
            "(EMV/BR Code). Pode estar incompleto, alterado ou não "
            "ser um Pix. Não pague sem confirmar a origem."))
        return analysis

    # CRC (campo 63): calculado sobre tudo até "6304".
    if "63" in fields:
        expected = _crc16(raw[:-4])
        if fields["63"].upper() != expected:
            analysis.add(Signal(
                "crc_invalido", "qr", 35, "Código de conferência inválido",
                "O CRC do payload não confere: o código foi alterado "
                "ou copiado com erro. Não pague com esse código."))
    else:
        analysis.add(Signal(
            "sem_crc", "qr", 20, "Sem código de conferência (CRC)",
            "QR Pix válido termina com um CRC de conferência. A "
            "ausência sugere código incompleto ou montado à mão."))

    merchant = {}
    try:
        merchant = _parse_tlv(fields.get("26", ""))
    except ValueError:
        analysis.add(Signal(
            "conta_ilegivel", "qr", 25, "Conta do recebedor ilegível",
            "Não deu para ler a chave dentro do código. Trate com "
            "cautela redobrada."))
    gui = merchant.get("00", "")
    if gui and gui.lower() != "br.gov.bcb.pix":
        analysis.add(Signal(
            "gui_inesperado", "qr", 25, "Identificador não é do Pix",
            f"O código se identifica como “{gui}”, não como Pix "
            "(br.gov.bcb.pix). Pode ser outro tipo de cobrança."))
    pix_key = merchant.get("01", "")
    if pix_key:
        key_analysis = analyze_pix_key(pix_key)
        analysis.merge(key_analysis)
        analysis.details["chave_tipo"] = key_analysis.details.get(
            "tipo_chave")
        analysis.details["chave_mascarada"] = key_analysis.details.get(
            "chave_mascarada")

    if fields.get("53") not in (None, "986"):
        analysis.add(Signal(
            "moeda_inesperada", "qr", 20, "Moeda não é real (BRL)",
            "O código indica outra moeda que não o real. Confira "
            "antes de pagar."))
    if fields.get("58") not in (None, "BR"):
        analysis.add(Signal(
            "pais_inesperado", "qr", 10, "País não é BR",
            "O código indica outro país. Pix é brasileiro; confira "
            "a origem da cobrança."))

    name = fields.get("59", "").strip()
    city = fields.get("60", "").strip()
    amount = fields.get("54", "").strip()
    txid = ""
    try:
        txid = _parse_tlv(fields.get("62", "")).get("05", "").strip()
    except ValueError:
        pass
    analysis.details.update({
        "nome_recebedor": name or None,
        "cidade": city or None,
        "valor": amount or None,
        "txid": txid or None,
    })

    if not name:
        analysis.add(Signal(
            "sem_nome", "qr", 20, "Sem nome do recebedor",
            "O código não traz o nome de quem recebe. Sem nome para "
            "conferir no app, o risco de pagar a pessoa errada "
            "aumenta."))
    elif _normalize(name).upper() in GENERIC_NAMES or len(name) <= 3:
        analysis.add(Signal(
            "nome_generico", "qr", 20, "Nome do recebedor genérico",
            f"O recebedor aparece só como “{name}”. Nome genérico "
            "dificulta conferir se é mesmo quem você espera pagar; "
            "compare com o nome que o app do banco mostrar."))
    if amount:
        analysis.add(Signal(
            "valor_presente", "qr", 10, "Valor já vem no código",
            f"O código já traz o valor (R$ {amount}). Confira se é "
            "exatamente o combinado: golpe comum é trocar o QR por "
            "outro com valor maior."))
        try:
            if float(amount) >= 1000:
                analysis.add(Signal(
                    "valor_alto", "qr", 10, "Valor alto",
                    "Valor de R$ 1.000 ou mais pede confirmação "
                    "extra, por outro canal, antes de pagar."))
        except ValueError:
            analysis.add(Signal(
                "valor_ilegivel", "qr", 20, "Valor ilegível",
                "O valor dentro do código não é um número válido."))
    if not txid or txid == "***":
        analysis.add(Signal(
            "txid_ausente", "qr", 5, "Sem identificador da cobrança",
            "O código não traz txid (identificador da cobrança). "
            "Isso é comum em QR estático, mas dificulta rastrear o "
            "pagamento depois."))
    return analysis


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

LEVEL_ICON = {"verde": "🟢", "amarelo": "🟡", "vermelho": "🔴"}
EXIT_CODES = {"verde": 0, "amarelo": 1, "vermelho": 2}
ANALYZERS = {
    "text": analyze_text,
    "url": analyze_url,
    "pix": analyze_pix_key,
    "qr": analyze_qr_payload,
}


def format_human(analysis: Analysis) -> str:
    lines = [
        f"{LEVEL_ICON[analysis.level]} {analysis.level.upper()} — "
        f"score {analysis.score}/100",
        analysis.summary,
        "",
    ]
    if analysis.signals:
        lines.append("Sinais encontrados:")
        for s in sorted(analysis.signals, key=lambda s: -s.weight):
            lines.append(f"  - [{s.weight}] {s.title}: {s.explanation}")
    else:
        lines.append("Sinais encontrados: nenhum pelas regras atuais.")
    details = {k: v for k, v in analysis.details.items() if v}
    if details:
        lines.append("")
        lines.append("Detalhes lidos:")
        for key, value in details.items():
            lines.append(f"  - {key}: {value}")
    lines += ["", f"Recomendação: {analysis.recommendation}",
              "", f"Aviso: {DISCLAIMER}"]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="scam_shield",
        description="Verificação educacional de sinais de golpe "
                    "(texto, URL, chave Pix, QR Pix). Sem rede. "
                    "Exit codes: 0 verde, 1 amarelo, 2 vermelho.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    helps = {
        "text": "analisa texto de mensagem (ex.: WhatsApp)",
        "url": "analisa um link/URL",
        "pix": "classifica uma chave Pix e confere o formato",
        "qr": "analisa o texto de um QR Pix (copia e cola)",
    }
    for name, help_text in helps.items():
        p = sub.add_parser(name, help=help_text)
        p.add_argument("value", nargs="+",
                       help="valor a analisar (entre aspas)")
        p.add_argument("--json", action="store_true",
                       help="saída em JSON")
    args = parser.parse_args(argv)

    analysis = ANALYZERS[args.command](" ".join(args.value))
    if args.json:
        print(json.dumps(analysis.to_dict(), ensure_ascii=False,
                         indent=2))
    else:
        print(format_human(analysis))
    return EXIT_CODES[analysis.level]


if __name__ == "__main__":
    raise SystemExit(main())
