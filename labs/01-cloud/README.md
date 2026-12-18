# 01 — Computação em nuvem

## Prática e escopo

O inventário em [assets.csv](../../data/assets.csv) representa oito ativos fictícios: API de ingestão, armazenamento de objetos, warehouse, portal de BI, orquestrador, serviço de segredos, monitoramento e repositório de backup.

| Conceito | Aplicação |
|---|---|
| On-premises x cloud | O laboratório é executado localmente; o inventário simula serviços gerenciados e infraestrutura |
| IaaS | Armazenamento de objetos, monitoramento e backup como abstrações de infraestrutura |
| PaaS | API, warehouse, orquestrador e serviço de segredos como abstrações de plataforma |
| SaaS | Portal analítico como aplicação consumida pelo usuário |
| Pública, privada, híbrida | Classificação didática dos modelos de implantação, não acesso público aos dados |

Cloud pública não implica exposição irrestrita de um dado. A política de laboratório proíbe acesso público aos ativos de classificação restrita. O risco é avaliado a partir do controle `public_access`, não do modelo cloud.

## Controles de arquitetura

- Segregação por responsabilidade, mínimo privilégio, MFA administrativa, logging e criptografia.
- Dashboard local, API somente leitura e autenticação por chaves efêmeras no ambiente.
- O [Dockerfile](../../Dockerfile) prevê usuário não-root, e o [Compose](../../compose.yaml) vincula as portas publicadas ao loopback, remove capabilities e restringe elevação de privilégio. A receita não é um ambiente cloud e não foi executada em Docker.
- Cloud pública real (OCI, AWS, Azure e GCP) exigiria conta de laboratório, permissões autorizadas, controles gerenciados e avaliação de custos. Nenhuma conta foi provisionada.

## Exercício

Execute `python -m src.pipeline`, filtre cada ativo no dashboard e avalie a diferença entre modelo de implantação e exposição configurada.
