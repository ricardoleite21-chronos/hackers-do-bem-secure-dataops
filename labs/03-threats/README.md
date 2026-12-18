# 03 — Ameaças cibernéticas e triagem defensiva

Sete casos sintéticos representam sinais comuns, sem executar ataque, malware, engenharia social real ou acesso não autorizado. O gerador contém somente identificadores de laboratório, tipos de eventos e resultados.

| Regra | Sinal | Tratamento |
|---|---|---|
| AUTH_BURST | Falhas repetidas de autenticação por ativo/ator | Conferir contexto e registrar para triagem |
| PRIVILEGE_CHANGE | Mudança bem-sucedida fora do papel administrativo da política fictícia | Conferir autorização da mudança |
| RESTRICTED_EXPORT | Exportação restrita fora de papel ou zona confiável definidos para o laboratório | Revisar autorização do dado |
| INTEGRITY_FAILURE | Falha de integridade reportada | Preservar evidência, verificar referência confiável |
| ENDPOINT_WARNING | Advertência sintética de sensor | Revisar sinal e encaminhar para responsável |
| SOCIAL_REPORT | Relato fictício de engenharia social | Registrar e encaminhar; não interagir com artefatos suspeitos |

Dois casos de autenticação repetida e um caso para cada outra regra totalizam sete alertas. A avaliação usa rótulos de cenário separados do detector. O baseline e controles negativos não geraram alerta nos testes.

## Prática e limitações

Execute o pipeline, selecione a aba Triagem e abra as evidências de um alerta. O ativo e os IDs de eventos permitem rastrear a origem. As recomendações sempre são DRY_RUN.

Uma regra de laboratório precisa de calibração e contexto em ambiente real. Um login falho pode ser legítimo; um alerta de endpoint não confirma malware; um relato de engenharia social não comprova comprometimento. Não calcular precisão, F1 ou efetividade operacional com esta amostra roteirizada. Não bloquear, conter ou acionar contas reais.
