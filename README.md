# SharpLiveBypass — Go Live no Discord (Windows Nativo .NET 11 + WPF)

O **SharpLiveBypass** é o port nativo para Windows em **C# / .NET 11 + WPF** do aplicativo desktop do [GoLiveBypass](https://github.com/bezumiya/GoLiveBypass), sob licença **GPL-3.0**.

Ele cria um túnel WireGuard (via **WireSock Secure Connect SDK**) **exclusivamente para o Discord** (`Discord`, `DiscordPTB` e `DiscordCanary`), devolvendo o Go Live e a câmera no Brasil sem transformar a internet do computador inteiro em VPN — jogos, navegador e outros aplicativos continuam na conexão normal.

---

## Principais Recursos

- **Interface nativa leve (Dark OLED em .NET 11 + WPF):** sem Electron/Chromium em segundo plano, com ícones vetoriais e layout limpo em duas colunas.
- **1 UAC para ativar, 0 UAC para desligar ou trocar de servidor:** um supervisor nativo (`--supervisor`) mantém o túnel ativo e permite recarregar novas rotas ao vivo sem pedir permissão novamente.
- **ProtonVPN integrado ou `.conf` manual:**
  - Login seguro na ProtonVPN (credenciais enviadas por `stdin`, nunca na linha de comando), com suporte a 2FA e janela WebView2 InPrivate para CAPTCHA.
  - Otimização automática de rota (ping + teste de velocidade), catálogo manual de servidores e troca automática de rota em caso de queda (*failover* sem novo UAC para contas Free).
  - Suporte completo a arquivos WireGuard `.conf` manuais (incluindo importação em 1 clique do perfil já salvo pelo GoLiveBypass original).
- **Integração completa com o Windows:**
  - Minimiza para a bandeja do relógio ao fechar no `X` mantendo o túnel ativo; sair pela bandeja desliga o túnel automaticamente.
  - Proteção de instância única e reinício automático do Discord ao ativar o bypass.
  - Inicialização com o Windows via API nativa do Registro (`HKCU\...\Run`, sem chamar `reg.exe`).
  - Instalador oficial do **WireSock Secure Connect SDK `3.8.2.1`** embutido, com verificação de integridade SHA-256.
  - Atualizações automáticas via **Velopack** (canais `Estável` e `Beta`, apontando exclusivamente para este repositório).
- **Coexistência segura:** todos os arquivos de dados ficam isolados em `%AppData%\SharpLiveBypass` (sem conflitar com a pasta do instalador nem com o GoLiveBypass original) e o app nunca encerra instâncias externas do WireSock.

---

## Como Baixar e Instalar

1. Acesse a página de **[Releases](https://github.com/GuilhermeRocha0404/SharpLiveBypass/releases)**.
2. Escolha o formato desejado nos arquivos da versão mais recente:
   - **`SharpLiveBypass-win-Setup.exe`** *(recomendado)*: instalador com atalhos e atualizações automáticas.
   - **`SharpLiveBypass-win-Portable.zip`**: versão portátil (basta extrair e executar).
3. Abra o **SharpLiveBypass**, entre na sua conta ProtonVPN (ou importe um `.conf`) e clique em **Ativar Bypass**.

> **Aviso sobre o Windows SmartScreen:** por ser um projeto open-source sem certificado pago de assinatura de código, o Windows pode exibir o aviso do SmartScreen na primeira execução (**Mais informações → Executar assim mesmo**). Você pode conferir a integridade de todos os arquivos usando o `SHA256SUMS.txt` publicado em cada release.

---

## Segurança e Privacidade

- **Zero PowerShell ou `reg.exe` em tempo de execução.**
- **Segredos protegidos:** senhas, códigos 2FA, tokens CAPTCHA e chaves privadas WireGuard nunca são gravados em `settings.json` e são ocultados automaticamente nos logs (`%AppData%\SharpLiveBypass\logs\gui.log`).
- **Escopo estrito:** apenas os executáveis oficiais do Discord são roteados pelo túnel.

---

## Desenvolvimento Local

Pré-requisitos no Windows:
- **.NET 11 SDK** (`net11.0-windows`)
- **Microsoft Edge WebView2 Runtime** (já incluso no Windows 10/11)
- Opcional: **Go** (para compilar `tools/proton-confgen`; sem Go instalado, use `golive-gui-win/scripts/fetch-proton-confgen.ps1`)

```powershell
cd golive-gui-win

# 1. Preparar o helper proton-confgen.exe para desenvolvimento local
.\scripts\fetch-proton-confgen.ps1

# 2. Compilar a solução em Release (0 avisos)
dotnet build SharpLiveBypass.slnx -c Release --no-incremental /warnaserror

# 3. Executar todos os testes automatizados (xUnit)
dotnet test SharpLiveBypass.slnx -c Release --no-build
```

Para mais detalhes técnicos, consulte [golive-gui-win/README.md](golive-gui-win/README.md).

---

## Bugs e suporte

O SharpLiveBypass é um port em C# do [GoLiveBypass](https://github.com/bezumiya/GoLiveBypass). Bugs do **app SharpLiveBypass** devem ser abertos aqui, pela aba Issues. Problemas do Discord ou do WireSock em si não são corrigidos por este projeto.

## Licença e Créditos

Distribuído sob a licença **GNU General Public License v3.0 (GPL-3.0)** — consulte o arquivo [LICENSE](LICENSE).

Baseado no projeto upstream [bezumiya/GoLiveBypass](https://github.com/bezumiya/GoLiveBypass), reutilizando o utilitário open-source `tools/proton-confgen`.
