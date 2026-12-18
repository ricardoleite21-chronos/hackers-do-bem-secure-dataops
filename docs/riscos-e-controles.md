# Registro de riscos e medidas propostas

## Método

Probabilidade ilustrativa por política (1 a 5) multiplicada pelo impacto hipotético do ativo (1 a 5). Faixas: LOW 1–5; MEDIUM 6–11; HIGH 12–19; CRITICAL 20–25. O score representa priorização no laboratório, não CVSS ou probabilidade observada de um ataque.

## Matriz dos achados

| Ativo | Controle | Score | Tratamento proposto |
|---|---|---:|---|
| A01 Ingestion API | TLS | 20 | Exigir TLS e validação de certificados |
| A01 Ingestion API | Mínimo privilégio | 20 | Revisar permissões |
| A02 Object storage | Acesso público | 25 | Restringir exposição |
| A02 Object storage | Criptografia em repouso | 20 | Aplicar criptografia gerenciada |
| A03 Analytics warehouse | Auditoria | 15 | Habilitar registro de eventos |
| A04 BI portal | MFA | 12 | Exigir autenticação forte |
| A05 Orchestrator | Backup testado | 12 | Planejar restauração autorizada |
| A06 Secrets service | Mínimo privilégio | 20 | Revisar escopo de permissões |
| A08 Backup repository | Criptografia em repouso | 20 | Proteger arquivos de backup |
| A08 Backup repository | Backup testado | 15 | Validar recuperação e integridade |

Os dez achados permanecem **OPEN_SIMULATED**: não foram corrigidos em recursos reais, porque os ativos são fictícios. O teste de restauração do SQLite é um experimento real de código e não encerra achados hipotéticos de serviços cloud.

## Mapa de decisões

- Priorizar riscos críticos por impacto e exposição; responsabilizar áreas fictícias de plataforma, governança e segurança.
- Registrar evidências esperadas para cada tratamento: configuração revisada, aprovação, teste e nova avaliação.
- Aceitação de risco depende de responsável autorizado e justificativa, não de automação.
- Nunca marcar conforme somente porque uma ação foi sugerida.

Resultado e IDs: [report.json](../outputs/report.json). A classificação de risco é independente da severidade de alertas.
