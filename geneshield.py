#!/usr/bin/env python3
"""GeneShield — pipeline educacional de proteção de dados genômicos.

Recebe um arquivo FASTA e produz uma versão protegida:
  * detecta identificadores potencialmente pessoais nos cabeçalhos
    (regras transparentes, documentadas em ARQUITETURA.md);
  * pseudonimiza os cabeçalhos com HMAC-SHA256 + salt local;
  * garante integridade com SHA-256 por sequência e cadeia de hashes
    (hash-chain) do lote, verificável com o subcomando `verify`;
  * registra log de auditoria (JSONL) sem gravar sequências nem
    cabeçalhos originais;
  * gera um relatório HTML (dashboard) só com contagens e metadados
    seguros — nunca com os identificadores detectados.

Somente biblioteca padrão do Python. Protótipo educacional: não é
produto médico, não substitui compliance com a LGPD nem revisão de
segurança profissional.

Uso:
    python3 geneshield.py protect data/sample_synthetic.fasta --out-dir out
    python3 geneshield.py verify out/protected.fasta out/manifest.json
    python3 geneshield.py report --dir out
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

VALID_BASES = set("ACGTUNRYSWKMBDHV")
GENESIS = hashlib.sha256(b"GENESHIELD-GENESIS-v1").hexdigest()

# ---------------------------------------------------------------------------
# Detecção de identificadores potencialmente pessoais (regras transparentes)
# ---------------------------------------------------------------------------
# Cada regra é um padrão simples e auditável. Elas têm falsos positivos e
# falsos negativos — o objetivo é sinalizar risco para revisão humana,
# não "provar" que um cabeçalho está limpo. Ver ARQUITETURA.md.

RULES: list[tuple[str, re.Pattern[str], str]] = [
    (
        "email",
        re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
        "Endereço de e-mail no cabeçalho",
    ),
    (
        "cpf_like",
        re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b|\b\d{11}\b"),
        "Padrão semelhante a CPF (formatado ou 11 dígitos seguidos)",
    ),
    (
        "date",
        re.compile(r"\b\d{2}/\d{2}/\d{4}\b|\b\d{4}-\d{2}-\d{2}\b"),
        "Data (possível data de nascimento ou de coleta)",
    ),
    (
        "phone_like",
        re.compile(r"(?:\+55\s?)?(?:\(\d{2}\)\s?)?9?\d{4}-\d{4}\b"),
        "Padrão semelhante a telefone brasileiro",
    ),
]

# Palavras que indicam campo pessoal no cabeçalho (ex.: "paciente=...",
# "nome: ...", "prontuario 123").
KEYWORD_RULE = (
    "personal_keyword",
    re.compile(
        r"\b(paciente|patient|nome|name|cpf|rg|prontu[aá]rio|nascimento|"
        r"dob|endere[cç]o|telefone|celular)\b",
        re.IGNORECASE,
    ),
    "Palavra-chave associada a dado pessoal",
)

# Heurística de nome próprio: duas ou mais palavras capitalizadas seguidas
# (ex.: "Maria Silva"). Termos científicos comuns são ignorados para
# reduzir falso positivo (ex.: "Homo sapiens" não é nome de pessoa aqui
# porque o epíteto é minúsculo; "Escherichia Coli" capitalizado geraria
# alerta — limitação conhecida e documentada).
NAME_LIKE = re.compile(r"\b[A-ZÁÉÍÓÚÂÊÔÃÕÇ][a-záéíóúâêôãõç]{2,}"
                       r"(?:\s+[A-ZÁÉÍÓÚÂÊÔÃÕÇ][a-záéíóúâêôãõç]{2,})+\b")
NAME_WHITELIST = {
    "Homo Sapiens", "Escherichia Coli", "Saccharomyces Cerevisiae",
    "Mus Musculus", "Drosophila Melanogaster", "Arabidopsis Thaliana",
}


@dataclass
class Finding:
    rule: str
    description: str
    # Trecho encontrado fica só em memória e no mapa sensível; nunca vai
    # para o relatório HTML nem para o log de auditoria.
    match: str = field(repr=False)


@dataclass
class FastaRecord:
    header: str
    sequence: str


def detect_identifiers(header: str) -> list[Finding]:
    """Aplica todas as regras de detecção a um cabeçalho FASTA."""
    findings: list[Finding] = []
    for rule, pattern, description in RULES:
        for m in pattern.finditer(header):
            findings.append(Finding(rule, description, m.group(0)))
    rule, pattern, description = KEYWORD_RULE
    for m in pattern.finditer(header):
        findings.append(Finding(rule, description, m.group(0)))
    for m in NAME_LIKE.finditer(header):
        if m.group(0) not in NAME_WHITELIST:
            findings.append(
                Finding("name_like", "Possível nome próprio (heurística)",
                        m.group(0))
            )
    return findings


# ---------------------------------------------------------------------------
# FASTA
# ---------------------------------------------------------------------------

def parse_fasta(text: str) -> list[FastaRecord]:
    records: list[FastaRecord] = []
    header: str | None = None
    chunks: list[str] = []

    def flush() -> None:
        if header is None:
            return
        sequence = "".join(chunks).upper().replace(" ", "")
        invalid = sorted(set(sequence) - VALID_BASES)
        if invalid:
            raise ValueError(
                f"Cabeçalho '{header.split()[0]}': bases inválidas "
                + ", ".join(invalid)
            )
        if not sequence:
            raise ValueError(f"Cabeçalho '{header.split()[0]}': sequência vazia.")
        records.append(FastaRecord(header=header, sequence=sequence))

    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith(">"):
            flush()
            header = line[1:].strip()
            if not header:
                raise ValueError("Cabeçalho FASTA vazio ('>' sem identificador).")
            chunks = []
        elif header is None:
            raise ValueError("Arquivo FASTA deve começar com um cabeçalho '>'.")
        else:
            chunks.append(line)
    flush()
    if not records:
        raise ValueError("Nenhuma sequência encontrada no arquivo FASTA.")
    return records


def gc_content(sequence: str) -> float:
    seq = sequence.upper()
    defined = sum(seq.count(b) for b in "ACGTU")
    if defined == 0:
        return 0.0
    return (seq.count("G") + seq.count("C")) / defined


# ---------------------------------------------------------------------------
# Pseudonimização e integridade
# ---------------------------------------------------------------------------

def pseudonym_for(header: str, salt: bytes) -> str:
    """ID estável para o mesmo (salt, cabeçalho); muda se o salt mudar.

    HMAC-SHA256 com salt local: sem o salt, não dá para testar palpites
    de cabeçalho contra o pseudônimo (ataque de dicionário). O salt e o
    mapa de correspondência são material sensível.
    """
    digest = hmac.new(salt, header.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"GS-{digest[:12]}"


def sequence_hash(sequence: str) -> str:
    return hashlib.sha256(sequence.upper().encode("ascii")).hexdigest()


def chain_step(previous_chain: str, pseudonym: str, seq_hash: str) -> str:
    payload = f"{previous_chain}|{pseudonym}|{seq_hash}".encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def load_or_create_salt(salt_file: Path) -> bytes:
    """Lê o salt local ou cria um novo (arquivo sensível, permissão 600)."""
    if salt_file.exists():
        return bytes.fromhex(salt_file.read_text(encoding="utf-8").strip())
    salt = secrets.token_bytes(32)
    salt_file.parent.mkdir(parents=True, exist_ok=True)
    salt_file.write_text(salt.hex() + "\n", encoding="utf-8")
    try:
        os.chmod(salt_file, 0o600)
    except OSError:
        pass  # melhor esforço; documentado no README
    return salt


# ---------------------------------------------------------------------------
# Auditoria (JSONL, sem sequências e sem cabeçalhos originais)
# ---------------------------------------------------------------------------

def audit(audit_file: Path, event: str, **details) -> None:
    entry = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "event": event,
        **details,
    }
    audit_file.parent.mkdir(parents=True, exist_ok=True)
    with audit_file.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


def read_audit(audit_file: Path) -> list[dict]:
    if not audit_file.exists():
        return []
    return [
        json.loads(line)
        for line in audit_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


# ---------------------------------------------------------------------------
# protect
# ---------------------------------------------------------------------------

def protect(input_fasta: Path, out_dir: Path, salt_file: Path | None) -> dict:
    records = parse_fasta(input_fasta.read_text(encoding="utf-8"))
    out_dir.mkdir(parents=True, exist_ok=True)
    salt = load_or_create_salt(salt_file or (out_dir / "salt.sensitive.txt"))
    audit_file = out_dir / "audit.jsonl"

    audit(audit_file, "protect_started", input_file=input_fasta.name,
          records=len(records))

    protected_lines: list[str] = []
    manifest_records: list[dict] = []
    id_map: dict[str, str] = {}
    findings_by_rule: dict[str, int] = {}
    total_findings = 0
    chain = GENESIS

    for record in records:
        findings = detect_identifiers(record.header)
        total_findings += len(findings)
        for f in findings:
            findings_by_rule[f.rule] = findings_by_rule.get(f.rule, 0) + 1

        pseudonym = pseudonym_for(record.header, salt)
        if pseudonym in id_map.values():
            raise ValueError(
                "Colisão de pseudônimo detectada; cabeçalhos duplicados "
                "ou colisão de hash. Revise o lote antes de prosseguir."
            )
        id_map[record.header] = pseudonym

        seq_hash = sequence_hash(record.sequence)
        chain = chain_step(chain, pseudonym, seq_hash)

        protected_lines.append(f">{pseudonym}")
        for i in range(0, len(record.sequence), 70):
            protected_lines.append(record.sequence[i : i + 70])

        manifest_records.append({
            "pseudonym": pseudonym,
            "length": len(record.sequence),
            "gc_content_percent": round(gc_content(record.sequence) * 100, 2),
            "sha256": seq_hash,
            "chain_hash": chain,
            "findings": len(findings),
            "finding_rules": sorted({f.rule for f in findings}),
        })
        audit(audit_file, "record_protected", pseudonym=pseudonym,
              length=len(record.sequence), findings=len(findings),
              finding_rules=sorted({f.rule for f in findings}))

    manifest = {
        "tool": "GeneShield",
        "version": "0.1.0",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "records": manifest_records,
        "chain_head": chain,
        "summary": {
            "sequences": len(records),
            "identifiers_detected": total_findings,
            "findings_by_rule": findings_by_rule,
            "mean_gc_percent": round(
                sum(r["gc_content_percent"] for r in manifest_records)
                / len(manifest_records), 2),
        },
    }

    (out_dir / "protected.fasta").write_text(
        "\n".join(protected_lines) + "\n", encoding="utf-8")
    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8")

    # Mapa de correspondência: material SENSÍVEL. Fica separado do FASTA
    # protegido e do relatório; quem tem o mapa reidentifica o lote.
    map_file = out_dir / "id_map.sensitive.json"
    map_file.write_text(
        json.dumps(
            {
                "_WARNING": (
                    "ARQUIVO SENSÍVEL: liga cabeçalhos originais aos "
                    "pseudônimos. Não compartilhe junto com o FASTA "
                    "protegido; guarde com acesso restrito."
                ),
                "map": id_map,
            },
            ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8")
    try:
        os.chmod(map_file, 0o600)
    except OSError:
        pass

    audit(audit_file, "protect_finished", sequences=len(records),
          identifiers_detected=total_findings, chain_head=chain)
    write_report(out_dir)
    audit(audit_file, "report_generated", file="report.html")
    return manifest


# ---------------------------------------------------------------------------
# verify
# ---------------------------------------------------------------------------

def verify(protected_fasta: Path, manifest_file: Path) -> list[str]:
    """Retorna lista de problemas; vazia = íntegro."""
    problems: list[str] = []
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    expected = manifest["records"]
    records = parse_fasta(protected_fasta.read_text(encoding="utf-8"))

    if len(records) != len(expected):
        problems.append(
            f"Quantidade de sequências diverge: arquivo tem {len(records)}, "
            f"manifest espera {len(expected)}."
        )

    chain = GENESIS
    for i, (record, exp) in enumerate(zip(records, expected)):
        pseudonym = record.header.split()[0]
        if pseudonym != exp["pseudonym"]:
            problems.append(
                f"Registro {i + 1}: pseudônimo '{pseudonym}' != esperado "
                f"'{exp['pseudonym']}' (troca de ordem ou substituição?)."
            )
        seq_hash = sequence_hash(record.sequence)
        if seq_hash != exp["sha256"]:
            problems.append(
                f"Registro {exp['pseudonym']}: SHA-256 da sequência diverge "
                "— sequência adulterada ou corrompida."
            )
        chain = chain_step(chain, pseudonym, seq_hash)
        if chain != exp["chain_hash"]:
            problems.append(
                f"Registro {exp['pseudonym']}: hash da cadeia diverge."
            )

    if chain != manifest["chain_head"]:
        problems.append("Cabeça da cadeia (chain_head) diverge do manifest.")
    return problems


# ---------------------------------------------------------------------------
# report (HTML)
# ---------------------------------------------------------------------------

def write_report(out_dir: Path) -> Path:
    manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    audit_entries = read_audit(out_dir / "audit.jsonl")
    summary = manifest["summary"]

    # Status de integridade recalculado na hora de gerar o relatório.
    problems = verify(out_dir / "protected.fasta", out_dir / "manifest.json")
    integrity_ok = not problems
    integrity_label = "ÍNTEGRO ✓" if integrity_ok else "ADULTERAÇÃO DETECTADA ✗"
    integrity_class = "ok" if integrity_ok else "bad"

    rule_rows = "".join(
        f"<tr><td>{html.escape(rule)}</td><td>{count}</td></tr>"
        for rule, count in sorted(summary["findings_by_rule"].items())
    ) or '<tr><td colspan="2">Nenhum identificador detectado</td></tr>'

    record_rows = "".join(
        "<tr>"
        f"<td><code>{html.escape(r['pseudonym'])}</code></td>"
        f"<td>{r['length']}</td>"
        f"<td>{r['gc_content_percent']:.2f}%</td>"
        f"<td>{r['findings']}</td>"
        f"<td><code>{r['sha256'][:16]}…</code></td>"
        "</tr>"
        for r in manifest["records"]
    )

    audit_rows = "".join(
        "<tr>"
        f"<td>{html.escape(e['timestamp_utc'][:19].replace('T', ' '))}</td>"
        f"<td>{html.escape(e['event'])}</td>"
        f"<td>{html.escape(str(e.get('pseudonym', '—')))}</td>"
        "</tr>"
        for e in audit_entries[-20:]
    )

    page = f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<title>GeneShield — Relatório de proteção de dados genômicos</title>
<style>
  body {{ font-family: system-ui, sans-serif; background:#0b1220; color:#e6edf3;
         margin:0; padding:2rem; }}
  h1 {{ font-size:1.6rem; }} h2 {{ font-size:1.1rem; margin-top:2rem; }}
  .sub {{ color:#8b98a9; }}
  .cards {{ display:flex; gap:1rem; flex-wrap:wrap; margin:1.5rem 0; }}
  .card {{ background:#121c2e; border:1px solid #22314d; border-radius:12px;
           padding:1rem 1.25rem; min-width:160px; }}
  .card .num {{ font-size:1.8rem; font-weight:700; }}
  .card .label {{ color:#8b98a9; font-size:.85rem; }}
  .ok {{ color:#3fb950; }} .bad {{ color:#f85149; }}
  table {{ border-collapse:collapse; width:100%; margin-top:.5rem; }}
  th, td {{ border-bottom:1px solid #22314d; padding:.45rem .6rem;
            text-align:left; font-size:.92rem; }}
  th {{ color:#8b98a9; }}
  code {{ color:#79c0ff; }}
  .note {{ background:#121c2e; border-left:4px solid #d29922;
           padding:.8rem 1rem; border-radius:6px; margin-top:2rem; }}
</style>
</head>
<body>
<h1>🛡️ GeneShield — Relatório de proteção</h1>
<p class="sub">Gerado em {html.escape(manifest['created_utc'][:19].replace('T', ' '))} UTC ·
Este relatório contém apenas contagens e metadados seguros:
nenhum identificador detectado e nenhuma sequência são exibidos aqui.</p>

<div class="cards">
  <div class="card"><div class="num">{summary['sequences']}</div>
    <div class="label">sequências protegidas</div></div>
  <div class="card"><div class="num">{summary['identifiers_detected']}</div>
    <div class="label">identificadores detectados e removidos dos cabeçalhos</div></div>
  <div class="card"><div class="num">{summary['mean_gc_percent']:.1f}%</div>
    <div class="label">conteúdo GC médio</div></div>
  <div class="card"><div class="num {integrity_class}">{integrity_label}</div>
    <div class="label">integridade (SHA-256 + cadeia de hashes)</div></div>
</div>

<h2>Identificadores por regra de detecção</h2>
<table><tr><th>Regra</th><th>Ocorrências</th></tr>{rule_rows}</table>

<h2>Sequências (pseudonimizadas)</h2>
<table>
<tr><th>Pseudônimo</th><th>Bases</th><th>GC</th>
    <th>Identificadores removidos</th><th>SHA-256 (início)</th></tr>
{record_rows}
</table>
<p class="sub">Cabeça da cadeia de hashes: <code>{manifest['chain_head']}</code></p>

<h2>Trilha de auditoria (últimos eventos)</h2>
<table><tr><th>Quando (UTC)</th><th>Evento</th><th>Pseudônimo</th></tr>
{audit_rows}</table>

<div class="note"><strong>Limites honestos:</strong> protótipo educacional.
A detecção usa regras simples (falsos positivos e negativos existem),
pseudonimização não é anonimização irreversível — quem tem o mapa de
correspondência e o salt reidentifica o lote — e nada aqui substitui
compliance com a LGPD nem revisão de segurança profissional.</div>
</body>
</html>
"""
    report_file = out_dir / "report.html"
    report_file.write_text(page, encoding="utf-8")
    return report_file


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="geneshield",
        description="Proteção educacional de dados genômicos (FASTA).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_protect = sub.add_parser("protect", help="protege um arquivo FASTA")
    p_protect.add_argument("input", type=Path)
    p_protect.add_argument("--out-dir", type=Path, default=Path("out"))
    p_protect.add_argument("--salt-file", type=Path, default=None,
                           help="arquivo do salt local (sensível); "
                                "padrão: <out-dir>/salt.sensitive.txt")

    p_verify = sub.add_parser("verify", help="verifica integridade")
    p_verify.add_argument("protected_fasta", type=Path)
    p_verify.add_argument("manifest", type=Path)

    p_report = sub.add_parser("report", help="(re)gera o relatório HTML")
    p_report.add_argument("--dir", type=Path, default=Path("out"))

    args = parser.parse_args(argv)
    try:
        if args.command == "protect":
            manifest = protect(args.input, args.out_dir, args.salt_file)
            s = manifest["summary"]
            print(f"Protegidas {s['sequences']} sequências; "
                  f"{s['identifiers_detected']} identificadores detectados "
                  f"e removidos dos cabeçalhos.")
            print(f"Saída em {args.out_dir}/: protected.fasta, manifest.json, "
                  "report.html, audit.jsonl")
            print("ATENÇÃO: id_map.sensitive.json e o salt são sensíveis — "
                  "não compartilhe junto com o FASTA protegido.")
            return 0
        if args.command == "verify":
            problems = verify(args.protected_fasta, args.manifest)
            if problems:
                print("INTEGRIDADE COMPROMETIDA:")
                for p in problems:
                    print(f"  - {p}")
                return 1
            print("Íntegro: sequências e cadeia de hashes conferem "
                  "com o manifest.")
            return 0
        if args.command == "report":
            report_file = write_report(args.dir)
            print(f"Relatório gerado: {report_file}")
            return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
