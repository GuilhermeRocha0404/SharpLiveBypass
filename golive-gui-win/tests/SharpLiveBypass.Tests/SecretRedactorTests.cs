using SharpLiveBypass.Core.Logging;
using SharpLiveBypass.Core.Security;

namespace SharpLiveBypass.Tests;

public sealed class SecretRedactorTests
{
    [Fact]
    public void RedactPatterns_MasksCredentialsTokensKeysEmailsAndUserPaths()
    {
        var input = """
            proxy=http://alice:supersecret@127.0.0.1:8080
            Authorization: Bearer secret-token-123
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            token=mfa.abcdefghijklmnopqrstuvwxyz123456
            url=https://gateway.discord.gg/?v=10&encoding=json
            email=guilherme@example.com
            path=C:\Users\Guilherme\AppData\Local\SharpLiveBypass
            error=as another user: Not authorized
            username=joao
            """;

        var output = SecretRedactor.RedactPatterns(input);

        Assert.Contains("http://alice:***@127.0.0.1:8080", output);
        Assert.Contains("Authorization: ***", output);
        Assert.Contains("PrivateKey = <chave-privada>", output);
        Assert.DoesNotContain("supersecret", output);
        Assert.DoesNotContain("secret-token-123", output);
        Assert.DoesNotContain("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", output);
        Assert.DoesNotContain("mfa.abcdefghijklmnopqrstuvwxyz123456", output);
        Assert.Contains("https://gateway.discord.gg/?<params>", output);
        Assert.Contains("email=<email>", output);
        Assert.Contains(@"C:\Users\<usuario>\AppData\Local\SharpLiveBypass", output);
        Assert.Contains("as another user: Not authorized", output);
        Assert.Contains("username=<usuario>", output);
    }

    [Fact]
    public void RedactKnownSecrets_And_FindRemainingSecrets_HandleRegexMetacharacters()
    {
        var secret = "p@ss(w0rd)+[test]*$";
        var raw = $"falha ao autenticar com {secret} na sessao";

        var redacted = SecretRedactor.Redact(raw, [secret]);
        Assert.DoesNotContain(secret, redacted);
        Assert.Empty(SecretRedactor.FindRemainingSecrets(redacted, [secret]));
        Assert.Single(SecretRedactor.FindRemainingSecrets(raw, [secret]));
    }

    [Fact]
    public void AppLogger_NeverWritesRegisteredPrivateKeyToDisk()
    {
        var dir = Path.Combine(Path.GetTempPath(), "SharpLiveBypassLogTest_" + Guid.NewGuid().ToString("N"));
        try
        {
            var logger = new AppLogger(dir);
            const string fakeKey = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
            logger.RegisterSecret(fakeKey);

            logger.Info("test", $"chave vazada {fakeKey} em C:\\Users\\Guilherme\\arquivo.conf");

            var logText = File.ReadAllText(logger.LogFilePath);
            Assert.DoesNotContain(fakeKey, logText);
            Assert.DoesNotContain("Guilherme", logText);
            Assert.Contains("<segredo>", logText);
            Assert.Contains(@"C:\Users\<usuario>", logText);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }
}
