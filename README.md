# 🛡️ GeneShield — proteção de dados genômicos e anti-golpe

[![tests](https://github.com/CaioScientistTI/GeneShield/actions/workflows/tests.yml/badge.svg)](https://github.com/CaioScientistTI/GeneShield/actions/workflows/tests.yml)

Protótipo educacional em Python (só biblioteca padrão), sem rede, com
dois braços que compartilham a mesma ideia — **regras transparentes e
explicáveis para sinalizar risco antes do dano**:

1. **Lab (FASTA)** — `geneshield.py` recebe um arquivo FASTA e produz
   uma versão protegida + relatório de risco: detecta identificadores
   pessoais nos cabeçalhos, pseudonimiza, garante integridade com
   cadeia de hashes, registra auditoria e gera um dashboard HTML.
2. **Anti-golpe** — `scam_shield.py` analisa texto de mensagem
   (ex.: WhatsApp), URL, chave Pix e texto de QR Pix (copia e cola),
   combinando sinais explicados em português simples num semáforo
   verde/amarelo/vermelho com score 0–100 e recomendação prática.

> **Limites honestos:** é um protótipo de estudo, construído do zero para
> aprender a interseção entre bioinformática e cibersegurança. **Não é
> produto médico, não é antivírus, não garante detecção de golpe e não
> substitui compliance com a LGPD** nem revisão de segurança
> profissional. Pseudonimização não é anonimização irreversível, e
> semáforo verde no anti-golpe **não** significa “seguro” — significa
> só que nenhum sinal forte foi encontrado pelas regras. Todos os
> dados de exemplo são sintéticos e fictícios.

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

## Braço anti-golpe (`scam_shield.py`)

Analisa quatro entradas comuns em golpes brasileiros, só com regras
locais e sem acessar a rede (nada é enviado para serviço externo):

| Comando | O que analisa | Sinais (exemplos) |
|---|---|---|
| `text` | texto de mensagem | “troquei de número”, urgência, sigilo, impersonação de banco/gerente/familiar, pedido de Pix/código/senha, promessa boa demais, ameaça de bloqueio; URLs no texto também são analisadas |
| `url` | link | encurtador, IP no lugar de domínio, punycode (`xn--`), `@` no endereço, subdomínios demais, domínio parecido com marca conhecida (lista curta e transparente), TLD incomum, sem HTTPS |
| `pix` | chave Pix | classifica o tipo (e-mail, telefone, CPF/CNPJ por formato + dígitos verificadores, chave aleatória UUID) e sinaliza formato inválido/suspeito; a chave sai mascarada |
| `qr` | texto do QR Pix (EMV/BR Code) | lê nome do recebedor, cidade, valor e txid, confere o CRC e sinaliza nome genérico, valor embutido, moeda/país inesperados; código ilegível vira cautela, não erro |

Saída: score 0–100 (soma dos pesos dos sinais), semáforo
(verde < 25, amarelo 25–59, vermelho ≥ 60), cada sinal com explicação
em português simples e uma recomendação prática. `--json` troca a
saída humana por JSON. Exit codes da análise: **0 verde, 1 amarelo,
2 vermelho** (útil em script). Exemplos sintéticos rotulados em
[`data/scam_examples.json`](data/scam_examples.json).

```bash
python3 scam_shield.py text "Oi mãe, troquei de número..."
python3 scam_shield.py url "https://exemplo.com.br"
python3 scam_shield.py pix "pessoa@exemplo.com.br"
python3 scam_shield.py qr "00020126...6304ABCD" --json
```

Saída real de demo (golpe clássico de WhatsApp/Pix, dados fictícios):

```console
$ python3 scam_shield.py text "Oi mãe, troquei de número, esse é meu número novo. Preciso urgente: faz um Pix de R$ 900 agora mesmo e não conta pra ninguém, é sigilo."
🔴 VERMELHO — score 90/100
Vários sinais fortes de golpe. Trate como golpe até prova em contrário, confirmada fora desta conversa.

Sinais encontrados:
  - [30] “Troquei de número”: Clássico golpe do falso familiar: a pessoa diz que trocou de número para você não estranhar o contato desconhecido. Ligue para o número antigo que você já tinha.
  - [25] Pedido de Pix/transferência: A mensagem pede dinheiro via Pix, transferência, depósito ou boleto. Confira quem recebe no app antes de confirmar — Pix confirmado é difícil de reverter.
  - [20] Pedido de sigilo: “Não conta pra ninguém” serve para impedir que alguém de fora perceba o golpe. Pedido honesto não precisa de segredo.
  - [15] Pressa/urgência: Golpista cria pressa para você não pensar nem confirmar. Pedido legítimo quase sempre pode esperar uma ligação de confirmação.

Recomendação: Não pague, não clique e não passe códigos nem senhas. Fale com a pessoa/empresa por um número ou app que você já tinha (nunca pelo contato que chegou na mensagem). Se já pagou, ligue para o banco imediatamente pelo número do cartão/app e guarde as provas da conversa.

Aviso: Protótipo educacional baseado em regras simples: pode falhar para os dois lados (falso positivo e falso negativo). Não é antivírus e não garante detecção de golpe.
```

**Limites do anti-golpe:** pesos são heurística transparente, não
probabilidade calibrada; a lista de marcas imitadas é curta; formato
de chave Pix válido não prova que a chave existe nem quem é o dono —
a conferência real é o nome do recebedor no app do banco; e golpe
bem escrito pode não disparar regra nenhuma (por isso verde nunca
diz “seguro”). No QR, a conta do recebedor é lida do campo 26 do
payload EMV (campo 27, quando presente sem o 26, recebe menos
checagens); chave Pix de telefone é reconhecida com `+55` ou no
formato `(DD) 9xxxx-xxxx` — celular cru de 11 dígitos pode ser
sinalizado como CPF inválido.

## Como testar

```bash
python3 -m unittest discover -s tests -v
```

41 testes (16 do braço Lab + 25 do anti-golpe), rodando também no CI
(GitHub Actions, Python 3.12, em push/PR para `main`). Os do Lab
cobrem detecção (incl. cabeçalho científico limpo), pseudonimização
estável, ausência de vazamento no FASTA protegido/auditoria/relatório,
verificação íntegra e detecção de adulteração. Os do anti-golpe
cobrem cada família de sinal (texto, URL, chave Pix, QR), semáforo,
saída JSON, exit codes da CLI via subprocesso, casos limpos que não
podem virar vermelho e os exemplos sintéticos de
`data/scam_examples.json` com o nível esperado de cada um.

## ⚠️ Material sensível

`id_map.sensitive.json` (mapa original → pseudônimo) e
`salt.sensitive.txt` **reidentificam o lote**. Eles são gerados com
permissão restrita (600) e devem ficar separados do FASTA protegido,
com acesso controlado. Compartilhar os três juntos anula a proteção.

## Documentação

- [ARQUITETURA.md](ARQUITETURA.md) — fluxo, decisões e ameaças (CIA)
- [ROADMAP.md](ROADMAP.md) — próximas versões
- [data/scam_examples.json](data/scam_examples.json) — exemplos
  sintéticos do anti-golpe com o nível esperado

## Licença

MIT — ver [LICENSE](LICENSE).
