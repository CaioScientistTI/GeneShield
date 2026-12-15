# 🛡️ GeneShield — proteção de dados genômicos

Protótipo educacional em Python (só biblioteca padrão) que recebe um
arquivo FASTA e produz uma versão protegida + relatório de risco:
detecta identificadores pessoais nos cabeçalhos, pseudonimiza, garante
integridade com cadeia de hashes, registra auditoria e gera um
dashboard HTML.

> **Limites honestos:** é um protótipo de estudo, construído do zero para
> aprender a interseção entre bioinformática e cibersegurança. **Não é
> produto médico, não substitui compliance com a LGPD** nem revisão de
> segurança profissional. Pseudonimização não é anonimização
> irreversível. Todos os dados de exemplo são sintéticos e fictícios.

## O problema

Cabeçalhos FASTA do mundo real frequentemente carregam o que não
deveriam: nome do paciente, CPF, data de nascimento, e-mail, telefone.
Compartilhar o arquivo "só com as sequências" pode vazar dado pessoal
sensível — e dado genômico identifica a pessoa e a família, sem
"reset de senha" possível. Ao mesmo tempo, quem recebe o arquivo
precisa ter certeza de que nenhuma sequência foi alterada no caminho.

O GeneShield ataca as duas pontas: **confidencialidade** (remover e
pseudonimizar identificadores) e **integridade** (provar que o lote
não foi adulterado), com **auditoria** do que foi feito.

## Como funciona

```
FASTA bruto ──► detecção ──► pseudonimização ──► FASTA protegido
                   │                │                    │
                   │                ├─► manifest.json (hashes + cadeia)
                   │                ├─► id_map.sensitive.json (SEPARADO)
                   │                └─► audit.jsonl (sem sequências)
                   └─► contagens por regra ──► report.html (dashboard)
```

1. **Detecção** — regras transparentes (regex + heurística) procuram
   e-mail, padrão de CPF, datas, telefone, palavras-chave pessoais
   (`paciente`, `nome`, `prontuário`…) e possíveis nomes próprios.
2. **Pseudonimização** — cada cabeçalho vira `GS-<12 hex>` via
   HMAC-SHA256 com **salt local**: estável para o mesmo lote/salt,
   inútil para ataque de dicionário sem o salt.
3. **Integridade** — SHA-256 de cada sequência + **cadeia de hashes**
   ligando os registros em ordem; trocar, remover ou reordenar qualquer
   sequência quebra a verificação.
4. **Auditoria** — `audit.jsonl` registra cada operação com timestamp,
   pseudônimo e contagens — **nunca** a sequência nem o cabeçalho original.
5. **Relatório** — `report.html` com nº de sequências, identificadores
   detectados/removidos por regra, GC médio, status de integridade e
   trilha de auditoria. O relatório **não exibe** os identificadores.

## Como rodar

```bash
# Proteger (gera protected.fasta, manifest.json, report.html,
# audit.jsonl, id_map.sensitive.json e salt.sensitive.txt em out/)
python3 geneshield.py protect data/sample_synthetic.fasta --out-dir out

# Verificar integridade (exit code != 0 se algo foi adulterado)
python3 geneshield.py verify out/protected.fasta out/manifest.json

# Regenerar o dashboard
python3 geneshield.py report --dir out
```

Abra `out/report.html` no navegador para ver o dashboard.

## Como testar

```bash
python3 -m unittest discover -s tests -v
```

16 testes cobrem detecção (incl. cabeçalho científico limpo),
pseudonimização estável, ausência de vazamento no FASTA protegido/
auditoria/relatório, verificação íntegra e detecção de adulteração
(sequência alterada e registro removido).

## ⚠️ Material sensível

`id_map.sensitive.json` (mapa original → pseudônimo) e
`salt.sensitive.txt` **reidentificam o lote**. Eles são gerados com
permissão restrita (600) e devem ficar separados do FASTA protegido,
com acesso controlado. Compartilhar os três juntos anula a proteção.

## Documentação

- [ARQUITETURA.md](ARQUITETURA.md) — fluxo, decisões e ameaças (CIA)
- [ROADMAP.md](ROADMAP.md) — próximas versões
- [ROTEIRO-VIDEO.md](ROTEIRO-VIDEO.md) — roteiro de vídeo (~45s)
- [POST-LINKEDIN.md](POST-LINKEDIN.md) — rascunho de post

## Licença

MIT — ver [LICENSE](LICENSE).
