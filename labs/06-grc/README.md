# 06 — Governança, Riscos e Compliance

O laboratório relaciona a tríade confidencialidade, integridade e disponibilidade (CID) a ativos analíticos, políticas, evidências e decisões. O inventário e riscos são fictícios, a matriz de controles é educacional e não comprova conformidade legal ou certificação NIST.

| Eixo | Aplicação |
|---|---|
| Confidencialidade | Classificação restrita, controle de acesso e criptografia |
| Integridade | SHA-256, assinaturas, chave estrangeira e histórico de evidência |
| Disponibilidade | Backup e restauração local com reconciliação |
| Governança | Registro de riscos, responsáveis fictícios, priorização e controles |
| Privacidade e ética | Dados sintéticos, minimização e limites explícitos de autorização |

## Mapa de referência NIST CSF 2.0

| Função | Evidência no projeto |
|---|---|
| Govern | Política do laboratório, riscos e responsabilidades |
| Identify | Inventário de ativos e identificação de achados |
| Protect | Controle de papéis da API e criptografia |
| Detect | Regras de alerta, trilha de eventos e avaliação de configuração |
| Respond | Recomendações DRY_RUN e [playbook](../../docs/playbook.md) |
| Recover | [Ensaio local de restauração](../../docs/evidence/recovery.json) |

## Política e responsabilidades fictícias

- Responsável por dados: classificação, permissões e período de retenção justificado.
- Engenharia: revisão de código, correção de controles e testes.
- Segurança: triagem e avaliação de incidentes; operações reais só com autorização.
- Reviewer: análise de riscos e acompanhamento das evidências.
- Nenhum colaborador deve copiar logs reais, credenciais ou dados pessoais a um repositório público.

A [matriz de riscos](../../docs/riscos-e-controles.md) descreve critério, achados e plano de tratamento. Para LGPD, o projeto usa princípios de minimização, proteção e finalidade como contexto educativo; não é análise jurídica nem certificação de conformidade.
