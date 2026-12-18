# Playbook de triagem e resposta — laboratório

Objetivo: orientar a análise dos sinais sintéticos. Não há procedimento de ataque nem resposta automática.

1. Registrar o alerta, origem, IDs de eventos, horário UTC e criticidade.
2. Verificar qualidade e contexto da informação. Distinguir evento observado, alerta e incidente confirmado.
3. Consultar o responsável autorizado pelo ativo; revisar mudança e permissões de referência quando aplicável.
4. Preservar evidências em armazenamento controlado; não abrir anexos suspeitos. A função de triagem não altera serviços.
5. Propor ações de proteção e recuperação para aprovação; não reiniciar, bloquear ou revogar contas no laboratório.
6. Documentar decisão, evidência, lições e atualização dos controles. Para dados pessoais ou incidente real, acionar responsáveis internos e avaliar requisitos aplicáveis.

## Exemplo de registro simulado

| Campo | Valor fictício |
|---|---|
| Identificador | RESTRICTED_EXPORT-E0495 |
| Ativo | A03 — Analytics warehouse |
| Evidência | E0495, evento de exportação fora da política fictícia |
| Classificação | Alerta HIGH, não incidente confirmado |
| Recomendação | Validar autorização com responsável pelos dados |
| Execução | Nenhuma; DRY_RUN |
| Próxima etapa | Revisar política de papel e zona, definir aprovação |

A evidência detalhada é reproduzível no [relatório](../outputs/report.json). Os controles NIST CSF são usados como linguagem de referência, não como um checklist de certificação.
