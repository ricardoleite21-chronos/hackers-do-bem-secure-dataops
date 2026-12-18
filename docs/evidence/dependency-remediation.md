# Evidência de DevSecOps: auditoria e remediação

O ambiente isolado de dependências do laboratório foi instalado com Python 3.12. A primeira consulta do pip-audit reportou 48 entradas de vulnerabilidades em três pacotes (o resultado pode conter IDs repetidos; não interpretar 48 como número de falhas únicas exploráveis).

| Pacote | Versão inicial | Entradas reportadas | Versão revisada |
|---|---|---:|---|
| Pillow | 12.3.0 | 42 | 13.0.0 |
| pytest | 9.0.2 | 2 | 9.0.3 |
| Streamlit | 1.52.1 | 4 | 1.68.0 |

Foram instaladas versões corrigidas em outro diretório de dependências, repetidos os 49 testes, a geração do painel e o Bandit, e consultada novamente a base pública de avisos. O [log final](pip-audit.log) mostra exit code 0 e nenhum aviso conhecido encontrado na consulta.

- [Resumo inicial derivado do JSON do auditor: IDs e versões de correção](pip-audit-before.json)
- [Log inicial](pip-audit-before.log)
- [Relatório final JSON](pip-audit.json)
- [Pytest pós-atualização](pytest.txt)
- [Bandit pós-atualização](bandit.json)

Há um aviso de depreciação do cliente de teste FastAPI/Starlette relativo a httpx, sem falha de teste. A evidência refere-se ao conjunto de pacotes fixado no momento desta entrega, não a ausência absoluta de vulnerabilidades. Atualize e revalide antes de qualquer uso diferente do laboratório. O audit não varreu imagens Docker, hosts, cloud ou clusters.
