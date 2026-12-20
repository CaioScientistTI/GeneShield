# Roadmap — GeneShield

Protótipo educacional em evolução. Cada versão é um passo de aprendizado
em bioinformática + cibersegurança, com testes acompanhando.

## v0.1 — MVP (atual)
- [x] Detecção de identificadores em cabeçalhos FASTA (regras transparentes)
- [x] Pseudonimização HMAC-SHA256 com salt local
- [x] SHA-256 por sequência + cadeia de hashes + `verify`
- [x] Log de auditoria JSONL sem conteúdo sensível
- [x] Dashboard HTML com contagens e status de integridade
- [x] Braço anti-golpe (`scam_shield.py`): texto/URL/chave Pix/QR Pix
      com semáforo de risco, sinais explicados, saída JSON e exit codes
- [x] Testes automatizados (41) e dados 100% sintéticos, com CI

## v0.2 — Detecção mais inteligente
- [ ] Validar dígitos verificadores do CPF (menos falso positivo)
- [ ] Suporte a FASTQ (cabeçalhos + qualidade)
- [ ] Relatório de revisão: listar registros sinalizados para decisão
      humana antes de pseudonimizar (modo interativo)
- [ ] Lista de quase-identificadores configurável por laboratório

## v0.3 — Integridade com autoria
- [ ] Assinatura do manifest (chave assimétrica) para provar autoria,
      não só consistência interna
- [ ] Ancoragem do `chain_head` (registro externo com timestamp)
- [ ] Verificação em lote de vários arquivos/manifests

## v0.4 — Proteção do material sensível
- [ ] Criptografia do mapa de correspondência com senha (KDF + AES
      via biblioteca auditada — nunca criptografia caseira)
- [ ] Rotação de salt e re-pseudonimização de lote
- [ ] Expiração/retenção programada do mapa (minimização de dados)

## v0.5 — Experiência e integração
- [ ] Interface web local simples (upload, dashboard, download)
- [ ] Exportação do relatório em PDF
- [ ] Integração com Biopython (`SeqIO`) e comparação de resultados
- [ ] Métricas de risco por lote ao longo do tempo

## Fora de escopo (de propósito)
- Antivírus ou garantia de detecção de golpe (o anti-golpe é
  educacional, por regras, e verde não significa “seguro”)
- Diagnóstico, decisão clínica ou qualquer uso médico
- Substituir programa de compliance LGPD, DPO ou auditoria de segurança
- Anonimização irreversível de sequências genômicas (problema de
  pesquisa em aberto — a sequência em si pode identificar)
