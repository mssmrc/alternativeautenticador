# Alternative Autenticador

Aplicativo de autenticação em dois fatores (2FA/TOTP) que roda **localmente no Windows**, sem nuvem e sem conta.

- Importa as contas do **Google Authenticator** pelo QR de exportação (print/foto, Ctrl+V ou arrastar).
- Aceita links `otpauth://` e `otpauth-migration://` e chaves digitadas à mão (ex.: contas que estavam no Microsoft Authenticator).
- Cofre criptografado com senha mestra (Argon2id + AES-256-GCM) em `%APPDATA%\Autenticador\cofre.json`.
- Bloqueio automático após 5 minutos sem uso; o servidor interno só aceita conexões do próprio PC, com token por execução.
- Janela própria via Microsoft Edge WebView2 (já incluso no Windows 10/11).

## Compilar

Requer Go 1.24+.

```sh
go test ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-H windowsgui -s -w" -o Autenticador.exe .
```

Para regerar o ícone e o manifesto (`rsrc_windows_amd64.syso`): `go run github.com/tc-hib/go-winres@latest make --arch amd64`.

Em Linux/macOS o app abre no navegador padrão (útil para desenvolvimento).

## Microsoft Authenticator

O Microsoft Authenticator não exporta contas. Para cada conta, cadastre um novo app autenticador no site do serviço, escolha "Não consigo escanear" e cole a chave na aba **Chave manual**.

## Bibliotecas de terceiros

- [gozxing](https://github.com/makiuchi-d/gozxing) (MIT; partes vindas do ZXing sob Apache-2.0) – leitura de QR code
- [go-webview2](https://github.com/jchv/go-webview2) (MIT) e go-winloader (MIT/ISC)
- golang.org/x/crypto, x/image, x/sys (BSD-3-Clause)

## Licença

MIT. Veja [LICENSE](LICENSE).
