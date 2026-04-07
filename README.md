# co

Um aplicativo de chat de terminal (TUI) construído em Go, que sincroniza mensagens através de repositórios do Dolt/Git e armazena dados localmente via SQLite.

## Como funciona

O projeto utiliza o framework [Bubble Tea](https://github.com/charmbracelet/bubbletea) para exibir a interface de usuário diretamente no seu terminal, e opera com o seguinte fluxo por baixo dos panos:

1. **Identidade Local**: Na primeira vez que é executado, o app gera de forma segura um par de chaves criptográficas (Ed25519) e o salva no arquivo `~/.co/identity.json`. Sua identidade pública será composta pelo seu usuário do sistema acompanhado de um hash da chave (ex: `usuario#1a2b3c4d`).
2. **Armazenamento e Assinatura**: Ao enviar mensagens, elas são imediatamente assinadas criptograficamente com a sua chave privada e salvas num banco de dados SQLite local (`~/.co/co.db`). Isso atesta a autenticidade de quem enviou.
3. **Sincronização Descentralizada**: A mágica da replicação de mensagens ocorre em background a cada poucos segundos. O app invoca comandos do sistema para realizar versionamento da pasta `~/.co`. Ele faz commit automático das novas mensagens (via `dolt`) e tenta atualizar o repositório puxando mudanças dos outros peers/servidor (via `git pull --rebase`).

## Estrutura do Projeto

- `cmd/co/main.go`: Ponto de entrada contendo a lógica da interface gráfica (TUI) com Bubble Tea e loops de sincronização.
- `internal/database/db.go`: Manipulação do banco SQLite, schemas e armazenamento de chaves/mensagens assinadas.
- `internal/identity/identity.go`: Geração das chaves Ed25519, hashing, verificação e assinatura de mensagens.

## Pré-requisitos

Para rodar este projeto sem erros, você precisará de:
- [Go](https://go.dev/) instalado.
- [Dolt](https://github.com/dolthub/dolt) instalado no seu PATH.
- Git configurado em seu sistema.

## Como rodar

```bash
# Clone este repositório e acesse a pasta raiz
go build -o co ./cmd/co/main.go

# Execute o chat
./co
```

Ao rodar pela primeira vez, será criada a pasta `~/.co` na home do seu usuário contendo seu banco de dados e arquivos de versão necessários para a sincronização.
