# SharpLiveBypass (Windows Nativo — .NET 11 + WPF)

**SharpLiveBypass** é o port nativo para Windows em **C# / .NET 11 + WPF (Fluent Design)** do aplicativo desktop do [GoLiveBypass](https://github.com/bezumiya/GoLiveBypass), licenciado sob **GPL-3.0**.

Ele cria um túnel WireGuard (via **WireSock Secure Connect SDK**) **apenas para o Discord oficial** (`Discord`, `DiscordPTB`, `DiscordCanary`), sem afetar jogos, navegador ou o restante do PC.

---

## Principais Recursos

- **Interface nativa leve e moderna (WPF Fluent):** segue automaticamente o tema Claro/Escuro do Windows, sem Electron/Chromium em segundo plano.
- **1 UAC na ativação, 0 UAC para desligar ou trocar de servidor:** um supervisor nativo (`--supervisor`) mantém o túnel e recarrega rotas ao vivo por arquivo de sinalização (`--reload-flag`).
- **Integração completa com ProtonVPN:** login seguro com credenciais enviadas por `stdin` (nunca na linha de comando), suporte a 2FA, janela WebView2 InPrivate para CAPTCHA, otimização de rota com teste de velocidade, catálogo manual e failover automático sem novo UAC (para contas Free).
- **Bandeja do sistema (System Tray) e inicialização com o Windows:** opção de minimizar para a bandeja ao fechar, proteção de instância única e autostart 100% via API nativa de Registro (`HKCU\...\Run`, sem `reg.exe`).
- **Instalador oficial do WireSock SDK `3.8.2.1`:** download direto de `wiresock.net` com verificação de integridade SHA-256.
- **Atualizações automáticas (Velopack):** canal `Estável` ou `Beta` apontando exclusivamente para `GuilhermeRocha0404/SharpLiveBypass`.
- **Coexistência segura com o GoLiveBypass original:** salva todos os dados em `%LocalAppData%\SharpLiveBypass` e oferece importação em 1 clique do `wireguard.conf` já existente do GoLiveBypass.

---

## Modelo de Segurança e Privacidade

- **Sem PowerShell ou `reg.exe` em tempo de execução:** evita falsos positivos de antivírus e injeção de comandos.
- **Segredos protegidos:** senhas, códigos 2FA, tokens CAPTCHA e `PrivateKey` do WireGuard nunca são gravados em `settings.json` nem aparecem nos logs (`logs\gui.log` aplica redação automática).
- **Verificação estrita de propriedade do WireSock:** o SharpLiveBypass só encerra processos `wiresock-client.exe` cujo perfil pertence ao próprio `%LocalAppData%\SharpLiveBypass`.
- **Aviso sobre o Windows SmartScreen:** por ser um projeto open-source sem certificado pago de assinatura de código (EV Code Signing), o Windows SmartScreen pode exibir um aviso na primeira execução do instalador ou executável portátil. Você sempre pode conferir o código-fonte completo e o arquivo `SHA256SUMS.txt` de cada release.

---

## Desenvolvimento Local

Pré-requisitos no Windows:
- **.NET 11 SDK** (`net11.0-windows`)
- **Microsoft Edge WebView2 Runtime** (já presente no Windows 10/11)
- Opcional: **Go** (para compilar `tools/proton-confgen` localmente; sem Go, use `scripts/fetch-proton-confgen.ps1` que baixa e valida o SHA-256 oficial)

```powershell
# 1. Preparar o helper proton-confgen.exe em .tools/ (apenas para dev local)
.\scripts\fetch-proton-confgen.ps1

# 2. Compilar a solução
dotnet build SharpLiveBypass.slnx -c Release --no-incremental

# 3. Rodar os testes automatizados (xUnit)
dotnet test SharpLiveBypass.slnx -c Release --no-build
```

---

## Licença e Créditos

Distribuído sob a licença **GNU General Public License v3.0 (GPL-3.0)** — consulte o arquivo [LICENSE](../LICENSE) na raiz do repositório.

Baseado no excelente projeto upstream [bezumiya/GoLiveBypass](https://github.com/bezumiya/GoLiveBypass), reutilizando o utilitário open-source `tools/proton-confgen`.
