# 02 — Desenvolvimento seguro e bancos de dados

O pipeline Python valida contratos, gera SQLite em arquivo temporário e reconcilia chaves estrangeiras. A API FastAPI expõe somente rotas GET; consultas com filtros usam parâmetros. O dashboard não utiliza banco de produção.

## Modelo de acesso

| Rota | Analista | Revisor |
|---|---|---|
| /health | Público no laboratório | Público no laboratório |
| /v1/summary | Sim | Sim |
| /v1/alerts | Sim | Sim |
| /v1/risks | Não | Sim |

As chaves do laboratório são geradas pelo operador e passadas por ambiente. As duas devem ser distintas e conter pelo menos 32 caracteres. Autorização falha de modo fechado quando não configurada; nenhum token é armazenado no Git.

**Importante:** o dashboard lê os dados sintéticos locais diretamente. Ele não herda a autenticação da API. Mantenha ambos vinculados ao loopback e não disponibilize publicamente. O modelo de dois papéis é uma demonstração limitada; não substitui SSO, RBAC corporativo, gestão de segredos, limitação de requisições, HTTPS implantado e auditoria de identidade.

## Prática

1. Gerar dados e relatório com `python -m src.generate_data` e `python -m src.pipeline`.
2. Executar `python -m pytest -q tests/test_api.py tests/test_model.py`.
3. Executar `python -m bandit -r src dashboard`.
4. Consultar [analytics.sql](../../sql/analytics.sql) em um cliente SQLite autorizado.

O pipeline de CI repete os testes e as verificações de dependências. CI remota não foi executada nesta entrega.
