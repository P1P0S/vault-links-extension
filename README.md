# Vault Links

Extensão Firefox offline para salvar e organizar links em um vault local criptografado.

## Princípios do MVP

- Sem servidor, banco externo, API remota, analytics, telemetria ou dependências carregadas em runtime.
- Dados persistidos somente em `browser.storage.local`.
- Chave derivada da senha com PBKDF2 e dados protegidos com AES-GCM via Web Crypto API.
- O manifesto solicita apenas `storage` e `tabs`.

## Como usar
- Acesse `about:debugging#/runtime/this-firefox`
