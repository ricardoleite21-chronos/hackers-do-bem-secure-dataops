# 04 — Vulnerabilidades, frameworks e processos

Dois planos de verificação:

1. **Configuração sintética:** sete políticas de inventário em [model.py](../../src/model.py). Elas avaliam exposição restrita, criptografia, TLS, privilégios, auditoria, MFA e backup.
2. **Código e dependências da aplicação real:** Bandit e pip-audit, com registros em [evidências](../../docs/evidence/).

O score de risco de configuração usa probabilidade ilustrativa (1–5) × impacto fictício do ativo (1–5). Não é CVSS, não é exploração nem um registro oficial de CVEs dos ativos fictícios.

## Executar

```bash
python -m src.pipeline
python -m bandit -r src dashboard -f json -o docs/evidence/bandit.json
python -m pip_audit --local
```

O segundo comando é análise estática, não uma prova de ausência de vulnerabilidades. O terceiro consulta uma base pública de avisos e requer internet. Avisos podem surgir depois desta entrega; atualize dependências, avalie compatibilidade e execute regressão. A auditoria inicial registrou avisos em três bibliotecas; o relatório antes/depois evidencia o tratamento.

## Escopo autorizado

O laboratório não realiza port scan, exploração, coleta de credenciais ou consulta a ativos externos. A revisão de dependências consulta apenas metadados públicos dos pacotes instalados.
