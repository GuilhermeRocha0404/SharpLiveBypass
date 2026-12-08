using SharpLiveBypass.Core.Proton;

namespace SharpLiveBypass.Tests;

public sealed class ProtonCaptchaValidatorTests
{
    [Fact]
    public void ParseChallenge_OfficialHttpsUrl_SucceedsAndStripsFragment()
    {
        var challenge = ProtonCaptchaValidator.ParseChallenge("https://vpn-api.proton.me/core/v4/captcha?Token=abc12345#frag");
        Assert.NotNull(challenge);
        Assert.Equal("https://vpn-api.proton.me", challenge!.Origin);
        Assert.Equal("abc12345", challenge.Challenge);
        Assert.DoesNotContain("#frag", challenge.Url);
    }

    [Theory]
    [InlineData("http://vpn-api.proton.me/core/v4/captcha?Token=abc12345")]
    [InlineData("https://evil-proton.me/core/v4/captcha?Token=abc12345")]
    [InlineData("https://proton.me.evil.com/core/v4/captcha?Token=abc12345")]
    [InlineData("https://vpn-api.proton.me/other/path?Token=abc12345")]
    [InlineData("https://vpn-api.proton.me/core/v4/captcha?Token=ab")]
    public void ParseChallenge_InvalidOrUntrustedUrls_ReturnsNull(string url)
    {
        Assert.Null(ProtonCaptchaValidator.ParseChallenge(url));
    }

    [Fact]
    public void ValidateResponse_RequiresChallengePrefixAndBoundedLength()
    {
        Assert.True(ProtonCaptchaValidator.ValidateResponse("abc12345:solved-token", "abc12345"));
        Assert.False(ProtonCaptchaValidator.ValidateResponse("abc12345:", "abc12345"));
        Assert.False(ProtonCaptchaValidator.ValidateResponse("wrong:solved-token", "abc12345"));
        Assert.False(ProtonCaptchaValidator.ValidateResponse("abc12345:" + new string('x', 17_000), "abc12345"));
    }
}
