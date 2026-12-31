# Secure DataOps Command Center | Hackers do Bem

[![Hackers do Bem](https://img.shields.io/badge/Hackers%20do%20Bem-B%C3%A1sico%2064h-17145D?style=flat-square)](https://hackersdobem.org.br/)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Read%20Only-009688?style=flat-square&logo=fastapi)](src/api.py)
[![Dashboard](https://img.shields.io/badge/Dashboard-FastAPI%20%2B%20SVG-009688?style=flat-square&logo=fastapi)](dashboard/app.py)
[![SQLite](https://img.shields.io/badge/SQLite-Validated-003B57?style=flat-square&logo=sqlite)](sql/schema.sql)
[![Pytest](https://img.shields.io/badge/Pytest-64%20aprovados-2E8B57?style=flat-square)](docs/evidence/remediation-v2-2026-12-30.txt)
[![Coverage](https://img.shields.io/badge/Cobertura-100%25-2E8B57?style=flat-square)](docs/evidence/remediation-v2-2026-12-30.txt)
[![Quality](https://github.com/ricardoleite21-chronos/hackers-do-bem-secure-dataops/actions/workflows/quality.yml/badge.svg)](https://github.com/ricardoleite21-chronos/hackers-do-bem-secure-dataops/actions/workflows/quality.yml)
[![Bandit](https://img.shields.io/badge/Bandit-0%20achados-2E8B57?style=flat-square)](docs/evidence/bandit.json)
[![pip-audit](https://img.shields.io/badge/pip--audit-0%20avisos-2E8B57?style=flat-square)](docs/evidence/remediation-v2-2026-12-30.txt)
[![Data](https://img.shields.io/badge/Dados-Sint%C3%A9ticos-087E89?style=flat-square)](data/events.csv)
[![License](https://img.shields.io/badge/C%C3%B3digo-MIT-087E89?style=flat-square)](LICENSE)

**Laboratório defensivo de Data Security, DevSecOps, governança e observabilidade de dados**, desenvolvido para aplicar os conhecimentos da formação em cibersegurança do programa Hackers do Bem, nível Básico.

**Autor:** Ricardo Oliveira Junqueira Leite

> Projeto independente e educacional. Todos os ativos, identidades, eventos e cenários são fictícios. Código, testes e evidências foram executados localmente; não há acesso a infraestrutura corporativa, ataque, varredura remota, malware ou resposta automática.

![Painel estático gerado a partir dos dados e resultados validados do laboratório](docs/assets/visao-executiva.svg)

## Certificação

| Informação | Detalhe |
|---|---|
| Formação | Curso Básico — Programa Hackers do Bem, Formação em Cibersegurança |
| Programa | Hackers do Bem — RNP, SENAI-SP, Softex e MCTI |
| Carga horária | 64 horas |
| Período | 25/03/2024 a 19/04/2024 |
| Emissão | 19/04/2024 |
| Código informado da credencial | 719332 |
| Certificado | [Imagem original](docs/certificates/hackers-do-bem-basico.webp) |
| Referência | [Site oficial](https://hackersdobem.org.br/) |

O certificado foi preservado como imagem original fornecida pelo autor. Não houve autenticação remota do QR code. Este projeto comprova práticas independentes relacionadas à formação básica, não uma certificação avançada ou oficial adicional.

## Problema de negócio e arquitetura

Como organizar evidências de segurança de pipelines analíticos, separar eventos de alertas, avaliar riscos de configuração e apoiar triagem humana com controles de acesso, integridade e governança?

```mermaid
flowchart LR
    A["Inventário e eventos sintéticos"] --> B["Validação de dados Python"]
    B --> C["SQLite: PK, FK, views"]
    B --> D["Motor de regras"]
    B --> E["Controles de configuração e riscos"]
    D --> C
    E --> C
    C --> F["API REST: somente leitura"]
    B --> G["FastAPI: dashboard HTML/SVG local"]
    D --> G
    E --> G
    C --> H["Backup e restauração"]
    D --> I["NDJSON para Elastic"]
    J["Criptografia e TLS em memória"] --> K["Evidências JSON"]
    H --> K
```

### Aderência ao conteúdo programático

| Eixo do nível Básico | Implementação |
|---|---|
| 01. Computação em nuvem | [Inventário e arquitetura IaaS/PaaS/SaaS](labs/01-cloud/README.md) |
| 02. Desenvolvimento | [Python, SQL, API, acesso e CI](labs/02-development/README.md) |
| 03. Ameaças | [Regras defensivas e triagem dry-run](labs/03-threats/README.md) |
| 04. Vulnerabilidades | [Políticas de configuração, Bandit e pip-audit](labs/04-vulnerabilities/README.md) |
| 05. Criptografia | [SHA-256, Fernet, assinatura Ed25519, X.509 e TLS](labs/05-cryptography/README.md) |
| 06. GRC | [CID, riscos, ética, NIST CSF e restauração](labs/06-grc/README.md) |

A página e o manual públicos confirmam 64 horas e seis eixos; o projeto não replica aulas originais. O NIST CSF 2.0 é referência complementar e não certificação. [Fontes e mapa de formação](docs/fontes-e-formacao.md)

## Resultados efetivos do cenário

| Indicador | Resultado |
|---|---:|
| Ativos fictícios | 8 |
| Eventos de entrada | 500 |
| Regras de detecção | 6 |
| Cenários sintéticos reconciliados | 7/7 |
| Alertas observados | 7 (4 HIGH e 3 MEDIUM) |
| Achados de configuração | 10 (6 CRITICAL e 4 HIGH) |
| Testes automatizados | 64/64 (100%) |
| Cobertura de instruções Python (src e dashboard) | 100% (542/542) |
| Bandit — achados na análise do código | 0 |
| pip-audit — versão 2, ambiente limpo | 0 vulnerabilidades conhecidas na consulta de 30/12/2026 |

Os alertas não são incidentes confirmados. Os dez riscos são condições fictícias a tratar, não CVEs ou falhas em equipamentos reais. O casamento exato de rótulos sintéticos não permite inferir acurácia em produção.

- [Relatório detalhado](outputs/report.json)
- [Dicionário e linhagem](docs/data-dictionary.md)
- [Matriz e plano de riscos](docs/riscos-e-controles.md)
- [Playbook de triagem](docs/playbook.md)
- [Remediação real de dependências (antes/depois)](docs/evidence/dependency-remediation.md)

### Destaque DevSecOps

Na auditoria histórica de 18/12/2026, a primeira consulta do ambiente Python encontrou 48 entradas de avisos em três pacotes (há IDs repetidos). As versões foram atualizadas, regressão e análise estática repetidas, e a auditoria final não retornou avisos conhecidos no conjunto instalado. Isso não garante segurança absoluta, nem elimina a necessidade de atualização contínua.

**Versão 2 — 30/12/2026:** a auditoria anterior identificou [CVE-2026-137940](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9) em Pillow 13.0.0, sem release corrigida disponível. Em vez de ignorar a vulnerabilidade, substituímos Streamlit e Matplotlib por FastAPI, HTML e SVG gerado em Python, sem decodificação de imagens e sem dependências de visualização externas. Preservados os filtros, gráficos, tabelas, triagem de evidências e exportação CSV. A instalação limpa exclui Pillow, 64 testes passaram, 542/542 instruções foram cobertas, Bandit apontou zero achados e pip-audit retornou zero avisos conhecidos. A auditoria permanece obrigatória. [Evidência da versão anterior](docs/evidence/validation-2026-12-30.txt) · [Evidência da remediação](docs/evidence/remediation-v2-2026-12-30.txt).

## Como executar

Requer Python 3.12. Não é preciso conta em nuvem. A instalação utiliza versões fixadas de dependências diretas e restrições de versões transitivas testadas no Linux; em outras plataformas, pode haver diferenças na resolução. Refaça o audit no ambiente de destino.

```bash
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m src.generate_data
python -m src.pipeline
python -m src.crypto_lab
python -m src.recovery
python -m pytest -q
python -m src.visual
python -m uvicorn dashboard.app:app --host 127.0.0.1 --port 8501
```

Acesse o painel FastAPI em http://127.0.0.1:8501. Os gráficos SVG e controles HTML não utilizam JavaScript ou serviços externos. O painel permite filtrar ativos, severidade de alertas e riscos, inspecionar evidências e exportar CSV. Ele lê dados locais, não herda a autorização da API; não exponha publicamente.

### API REST somente leitura

Gere chaves aleatórias diferentes para os dois papéis em cada laboratório:

```bash
# Linux/macOS
export LAB_ANALYST_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export LAB_REVIEWER_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
python -m uvicorn src.api:app --host 127.0.0.1 --port 8000
```

PowerShell: substitua os dois exports por `$env:LAB_ANALYST_TOKEN = python -c "import secrets; print(secrets.token_urlsafe(32))"` e o equivalente de reviewer. Não poste chaves nem versione arquivos de segredos.

O endpoint `/docs` oferece a interface Swagger para ações GET locais. Use o botão Authorize e a chave do papel escolhido. `/v1/summary` e `/v1/alerts` aceitam ambos os papéis; `/v1/risks` exige reviewer. Se o acesso não estiver configurado, a API retorna 503; chaves ausentes/incorretas retornam 401; analista em rota exclusiva de reviewer retorna 403. Não há endpoint de mutação.

**Importante:** a demonstração HTTP é exclusiva de loopback; TLS foi exercitado separadamente com handshake OpenSSL em memória, não implantação HTTPS da API.

### Verificar segurança

```bash
python -m bandit -r src dashboard
python -m pip_audit --local
```

O pip-audit precisa de acesso à base pública de avisos. A revisão não analisa um host ou serviço remoto. O arquivo [constraints.txt](constraints.txt) registra as versões do snapshot validado (sem hashes de instalação).

### Docker e Elastic (opcionais)

A receita [Docker Compose](compose.yaml) é para uma estação de laboratório com Docker instalado; configure as duas chaves distintas antes de `docker compose up --build`. As portas são vinculadas a 127.0.0.1. A receita é documentada, não executada nesta entrega.

O pipeline produz 507 documentos no [formato NDJSON Bulk](outputs/elastic-bulk.ndjson) para os dois índices fictícios. A [extensão Elastic/Kibana](elastic/README.md) apresenta mapeamento e consultas para uso posterior em instância autorizada com autenticação e TLS. Elasticsearch e Kibana nativos não foram executados.

## Qualidade e comprovação

| Verificação | Resultado | Evidência |
|---|---|---|
| SQLite: carga, FK, integridade e reconciliação | Executada | [JSON](docs/evidence/pipeline.json) |
| 7 cenários controlados | Reconciliados | [report.json](outputs/report.json) |
| API FastAPI (TestClient): permissões, filtros e rotas GET | Aprovada | [Tests](tests/test_api.py) |
| Dashboard FastAPI HTML/SVG: renderização, filtros, evidências, CSV | Aprovado | [Tests](tests/test_dashboard.py) |
| Criptografia, assinatura, certificados e TLS 1.3 em memória | Aprovados | [JSON](docs/evidence/crypto-lab.json) |
| Backup/restauração SQLite local | Aprovada | [JSON](docs/evidence/recovery.json) |
| Pytest – versão 2 (64 testes) | Aprovados | [Log](docs/evidence/remediation-v2-2026-12-30.txt) |
| Bandit | 0 achados no código analisado | [JSON](docs/evidence/bandit.json) |
| pip-audit pós-remediação (histórico 18/12) | 0 avisos naquela consulta | [JSON histórico](docs/evidence/pip-audit.json) |
| pip-audit (versão 2) | 0 avisos conhecidos, Pillow removido | [Evidência](docs/evidence/remediation-v2-2026-12-30.txt) |
| Reprodução em cópia limpa | Aprovada | [Log](docs/evidence/reproducibility.txt) |
| Exportação Elastic NDJSON | Gerada e validada localmente | [Tests](tests/test_model.py) |
| Docker/Elastic nativos | Receitas documentadas, não executadas | [Docker](compose.yaml) / [Elastic](elastic/README.md) |
| GitHub Actions | Restaurado; exige 100% cobertura, Bandit e auditoria de dependências | [Workflow](.github/workflows/quality.yml) |

Os testes de interface e API utilizam cliente ASGI, não comprovam publicação em servidor externo. O teste de restauração reconcilia os fingerprints lógicos das cinco tabelas em cópia temporária, sem demonstrar RTO/RPO de produção.

## Estrutura do repositório

```text
.
├── .github/workflows/     # CI DevSecOps
├── dashboard/             # aplicação interativa
├── data/                  # inventário, eventos e rótulos fictícios
├── docs/                  # certificado, matriz, playbook, evidências e referências
├── elastic/               # extensão opcional com template e consultas
├── labs/                  # seis eixos da formação
├── outputs/               # resultados JSON e NDJSON
├── sql/                   # esquema e consultas SQLite
├── src/                   # ETL, detecção, API, crypto, recuperação e visual
├── tests/                 # testes automatizados
├── Dockerfile
├── compose.yaml
├── constraints.txt
├── requirements.txt
├── LICENSE
└── README.md
```

## Competências demonstradas

Cybersecurity Fundamentals · Data Security · DevSecOps · Data Governance · Cloud Security Concepts · Logging · DataOps Observability · Risk Management · Python · SQL · API Security · Cryptography · Security Testing.

## Licença

Código original, dados sintéticos e documentação sob [MIT](LICENSE). Certificado e materiais de terceiros não são abrangidos por essa licença.
