using SharpLiveBypass.Core.WireSock;

namespace SharpLiveBypass.Tests;

public sealed class WireSockSupervisorValidationTests
{
    private const string ValidBaseProfile = """
        [Interface]
        PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        Address = 10.2.0.2/32

        [Peer]
        PublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
        AllowedIPs = 0.0.0.0/0
        Endpoint = 1.2.3.4:51820
        #@ws:AllowedApps = Discord.exe
        """;

    [Fact]
    public void ValidateElevatedProfileContent_ValidProfileWithAllowedApps_Succeeds()
    {
        var (isValid, error) = WireSockSupervisor.ValidateElevatedProfileContent(ValidBaseProfile);
        Assert.True(isValid, error);
    }

    [Theory]
    [InlineData("PreUp = calc.exe")]
    [InlineData("PostUp = powershell.exe -c whoami")]
    [InlineData("PreDown = cmd.exe /c del *")]
    [InlineData("PostDown = notepad.exe")]
    [InlineData("SaveConfig = true")]
    public void ValidateElevatedProfileContent_RejectsDangerousHooks(string hookLine)
    {
        var tampered = ValidBaseProfile.Replace("Address = 10.2.0.2/32", $"Address = 10.2.0.2/32\n{hookLine}");
        var (isValid, error) = WireSockSupervisor.ValidateElevatedProfileContent(tampered);
        Assert.False(isValid);
        Assert.Contains("WIRESOCK_PROFILE", error);
    }

    [Fact]
    public void ValidateElevatedProfileContent_RejectsMissingAllowedAppsInPeer()
    {
        var withoutAllowedApps = ValidBaseProfile.Replace("#@ws:AllowedApps = Discord.exe", "");
        var (isValid, error) = WireSockSupervisor.ValidateElevatedProfileContent(withoutAllowedApps);
        Assert.False(isValid);
        Assert.Contains("AllowedApps", error);
    }

    [Fact]
    public void TryParseArgs_ParsesOptionalReloadFlag()
    {
        var args = new[]
        {
            "--supervisor",
            "--config", @"C:\data\wiresock-discord.conf",
            "--result", @"C:\data\res.txt",
            "--stop-flag", @"C:\data\stop.flag",
            "--reload-flag", @"C:\data\reload.flag",
            "--stdout", @"C:\data\out.log",
            "--stderr", @"C:\data\err.log",
            "--gui-pid", "1234"
        };

        Assert.True(WireSockSupervisor.TryParseArgs(args, out var opts));
        Assert.NotNull(opts);
        Assert.Equal(@"C:\data\reload.flag", opts!.ReloadFlagPath);
    }
}
