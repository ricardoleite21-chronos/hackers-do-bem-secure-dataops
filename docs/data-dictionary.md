# Dicionário e linhagem

Todos os registros são criados por [generate_data.py](../src/generate_data.py), não coletados de fonte real. As datas (10–19/04/2024 UTC) são apenas referência narrativa do período do curso. Não existem endereços IP, tokens, nomes de clientes, payloads, anexos ou dados de empresa.

| Arquivo | Granularidade | Chave |
|---|---|---|
| assets.csv | 8 ativos fictícios | asset_id |
| events.csv | 500 eventos | event_id |
| scenario_labels.json | 7 cenários esperados | scenario; event_ids |
| report.json | resumo + 7 alertas + 10 riscos | alert_id e risk_id |
| elastic-bulk.ndjson | uma ação e documento por evento/alerta | ID estável do registro |
| security.sqlite | cinco tabelas | PKs e FKs |

## Campos

**assets:** asset_id, asset_name, service_model (IaaS/PaaS/SaaS), deployment_model (public/private/hybrid), classification (internal/restricted), impact (1–5), sete controles binários.

**events:** event_id, timestamp (UTC), asset_id (FK), actor (identificador lab-*), role (admin/analyst/service), event_type, outcome (SUCCESS/FAILED/REPORTED conforme tipo) e zone (trusted/untrusted, classificação fictícia).

**alerts:** ID, regra, severidade, ativo, timestamp, ator fictício, mensagem, recomendação, modo DRY_RUN. Os IDs de evidência são armazenados na tabela associativa alert_evidence; não são cargas de ataque.

**risks:** ID, ativo, código e campo da política, título, probabilidade, impacto, score, severidade, recomendação, função CSF e status.

O detector não lê rótulos de cenário. O pipeline compara seus resultados ao final. Os sete cenários casam exatamente com os eventos esperados; 0 alertas não rotulados nesse conjunto. Não extrapolar para frequência real de falsos positivos ou detecção em produção.

## Segurança do pacote

A base SQLite é gerada localmente, não publicada no ZIP. CSVs e JSON sintéticos são versionados para inspeção. O certificado é individual e excluído da licença do código. Não inserir logs, credenciais, chaves ou certificados de infraestrutura genuínos.
