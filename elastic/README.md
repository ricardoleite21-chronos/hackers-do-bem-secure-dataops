# Elasticsearch / Kibana — extensão opcional

A exportação [elastic-bulk.ndjson](../outputs/elastic-bulk.ndjson) foi produzida efetivamente pelo pipeline e validada em teste de formato. São 500 documentos de eventos e 7 documentos de alertas, cada um precedido por sua ação NDJSON e identificador estável, total de 1.014 linhas.

O motor nativo Elasticsearch/Kibana não foi executado nesta entrega. A detecção principal usa Python e SQLite, não depende da Elastic.

Para complementar em laboratório autorizado:

1. Instalar uma instância local compatível de Elasticsearch/Kibana seguindo [documentação oficial](https://www.elastic.co/docs/deploy-manage/deploy/self-managed/install-elasticsearch-docker-basic). Manter autenticação e TLS habilitados.
2. Criar credencial de ingestão limitada aos índices de laboratório `secure-dataops-events-lab` e `secure-dataops-alerts-lab`; não reutilizar credencial de produção.
3. Conferir o [mapeamento](index-template.json), instalar explicitamente apenas no laboratório e enviar a exportação com cliente autenticado conforme a [API Bulk](https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-bulk). Não desabilitar validação TLS.
4. Conferir respostas por item e reconciliar a contagem esperada com o relatório; criar data views correspondentes em Kibana, campo temporal `@timestamp`.
5. Usar [consultas de exemplo](queries.json) para analisar volume e regras exclusivamente nos índices fictícios.

O pacote não contém credencial, cliente que faça upload automático ou configurações que desabilitem segurança do Elasticsearch. O arquivo NDJSON tem operações de indexação para os índices do laboratório; não o use em cluster corporativo.
