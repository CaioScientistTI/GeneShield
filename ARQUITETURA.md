# Arquitetura — GeneShield

Dois braços independentes, mesmo princípio (regras transparentes,
só biblioteca padrão, sem rede): o **Lab** (`geneshield.py`, proteção
de FASTA, detalhado abaixo) e o **anti-golpe** (`scam_shield.py`).

## Braço anti-golpe (resumo)

`scam_shield.py` analisa texto de mensagem, URL, chave Pix e payload
de QR Pix (EMV/BR Code). Cada regra que dispara vira um sinal com
peso e explicação em português simples; o score (soma dos pesos,
teto 100) mapeia para o semáforo verde (< 25), amarelo (25–59) ou
vermelho (≥ 60), sempre com recomendação prática. Verde nunca afirma
segurança. Decisões: sem rede e sem consulta externa (chave Pix é só
classificada por formato, com dígitos verificadores de CPF/CNPJ
calculados localmente e saída mascarada); lista de marcas imitadas
curta e explícita no código; QR ilegível vira sinal de cautela em vez
de exceção; pesos são heurística auditável, não probabilidade —
falsos positivos/negativos são esperados e documentados no README.

## Fluxo (braço Lab)

```
                ┌──────────────────────────────────────────────┐
 FASTA bruto ──►│ parse + validação de bases                   │
                │ detecção de identificadores (regras)         │
                │ pseudonimização HMAC-SHA256(cabeçalho, salt) │
                │ SHA-256(sequência) + cadeia de hashes        │
                └──────┬───────────────┬──────────────┬────────┘
                       ▼               ▼              ▼
               protected.fasta   manifest.json   audit.jsonl
               (compartilhável)  (compartilhável) (compartilhável)
                       │
                       └──► report.html (só contagens/metadados)

   Material sensível, NUNCA junto do lote compartilhado:
   id_map.sensitive.json (original → pseudônimo) + salt.sensitive.txt
```

## Decisões de desenho

| Decisão | Por quê |
|---|---|
| Só biblioteca padrão | Zero dependência = zero superfície extra de instalação; roda em qualquer Python 3.10+. |
| Pseudônimo via HMAC com salt local | Hash puro do cabeçalho permitiria ataque de dicionário (testar nomes/CPFs prováveis). Com salt secreto, o pseudônimo não confirma palpites. |
| Mapa de correspondência em arquivo separado e marcado | Pseudonimização útil precisa ser reversível por quem tem direito; separar o mapa torna o risco explícito e controlável. |
| Cadeia de hashes (hash-chain) | Hash por sequência detecta alteração; a cadeia detecta também remoção, inserção e reordenação do lote. |
| Auditoria sem sequências/cabeçalhos | Log também vaza. Registra-se o fato e as contagens, não o conteúdo sensível. |
| Relatório só com contagens | Dashboard é para compartilhar; exibir o identificador detectado recriaria o vazamento. |
| Regras de detecção simples e documentadas | Transparência > caixa-preta: dá para auditar, testar e explicar cada alerta. O preço são falsos positivos/negativos conhecidos. |
| Permissão 600 nos arquivos sensíveis | Melhor esforço no sistema de arquivos; não substitui controle de acesso de verdade. |

## Regras de detecção (transparentes)

| Regra | O que procura | Limitação conhecida |
|---|---|---|
| `email` | padrão de e-mail | — |
| `cpf_like` | `000.000.000-00` ou 11 dígitos seguidos | não valida dígitos verificadores; qualquer número de 11 dígitos alerta |
| `date` | `dd/mm/aaaa` ou `aaaa-mm-dd` | data de coleta também alerta (de propósito: é quase-identificador) |
| `phone_like` | padrão de telefone brasileiro | formatos incomuns escapam |
| `personal_keyword` | paciente, nome, cpf, rg, prontuário, nascimento, endereço, telefone… | palavra sozinha não é dado pessoal; sinaliza campo para revisão |
| `name_like` | 2+ palavras capitalizadas seguidas | heurística: nomes científicos capitalizados geram falso positivo; nome em minúsculas escapa |

**O que a detecção NÃO faz:** não lê a sequência em si (a própria
sequência genômica pode ser identificadora), não detecta identificadores
codificados/ofuscados e não garante cabeçalho "limpo". É uma rede de
segurança para revisão humana, não uma prova de anonimato.

## Ameaças consideradas (tríade CIA)

### Confidencialidade
- **Vazamento por cabeçalho** ao compartilhar FASTA → detecção +
  pseudonimização + relatório sem identificadores.
- **Reidentificação por dicionário** contra pseudônimos → HMAC com salt.
- **Mapa/salt junto do lote** → arquivos separados, nomeados
  `.sensitive`, permissão restrita, aviso na CLI e no README.
- Fora de escopo: criptografia do arquivo em repouso/trânsito, controle
  de acesso multiusuário, anonimização da sequência em si.

### Integridade
- **Alteração acidental ou maliciosa** de uma base → SHA-256 por sequência.
- **Remoção/inserção/reordenação** de registros → cadeia de hashes +
  `chain_head` no manifest; `verify` retorna exit code ≠ 0.
- Fora de escopo: assinatura digital de quem produziu o lote (o manifest
  prova consistência interna, não autoria — quem adultera pode gerar um
  manifest novo; por isso o `chain_head` deveria ser ancorado fora do
  lote, ex.: enviado por outro canal). Ver ROADMAP.

### Disponibilidade
- Pipeline local, sem rede e sem dependências: funciona offline e não
  cria ponto único de falha externo.
- Auditoria em JSONL append-only facilita reconstruir o que aconteceu.
- Fora de escopo: backup, recuperação de desastre, alta disponibilidade.

## Privacidade e LGPD (contexto, não compliance)

Dados genéticos e de saúde são **dados pessoais sensíveis** na LGPD.
Pseudonimização reduz risco e é uma medida técnica reconhecida, mas o
dado pseudonimizado continua sendo dado pessoal enquanto existir meio
de reidentificação (o mapa). Este protótipo demonstra o conceito;
um uso real exigiria base legal, governança, controle de acesso,
registro de operações de tratamento e revisão jurídica/segurança.
