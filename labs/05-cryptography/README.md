# 05 — Criptografia e protocolos seguros

O [módulo crypto_lab](../../src/crypto_lab.py) implementa demonstrações reais com dados fictícios e bibliotecas consolidadas:

| Técnica | Evidência |
|---|---|
| SHA-256 | Reconciliação com referência confiável e detecção de alteração |
| Fernet | Criptografia autenticada simétrica; ida/volta e rejeição de texto cifrado modificado |
| Ed25519 | Assinatura e verificação; conteúdo alterado rejeitado |
| X.509 e PKI | CA efêmera e folha assinada, verificação didática de emissor, assinatura, validade e nome |
| TLS | Handshake real OpenSSL em memória, com CA confiada pelo cliente; hostname errado rejeitado |

A referência SHA-256 é adequada à verificação de integridade quando obtida de fonte confiável. Sozinha não prova origem nem serve como hash de senha.

Execute:

```bash
python -m src.crypto_lab
python -m pytest -q tests/test_crypto.py
```

[Resultados observados](../../docs/evidence/crypto-lab.json). As chaves do exercício são efêmeras. Na demonstração TLS, a chave de folha é escrita apenas em diretório temporário privado, removido ao final. Nenhuma chave privada é distribuída. A verificação própria de certificado é didática e não substitui validação PKIX; o handshake usa validação de certificado/hostname do OpenSSL.

Não há serviço HTTPS implantado ou certificado emitido por CA pública. Não exponha API HTTP fora do loopback. Em projeto real, use PKI e gerenciamento de chaves autorizados.
