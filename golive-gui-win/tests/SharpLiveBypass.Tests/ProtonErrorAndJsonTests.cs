using System.Text.Json;
using SharpLiveBypass.Core.Proton;

namespace SharpLiveBypass.Tests;

public sealed class ProtonErrorAndJsonTests
{
    [Fact]
    public void ClassifyText_AppVersionCode5003_TakesPrecedenceOverOtherPatterns()
    {
        var result = ProtonErrorClassifier.ClassifyText("authentication failed with code: 5003 invalid credential");
        Assert.Equal(ProtonLoginErrorCode.AppVersionUnsupported, result.Code);
        Assert.False(result.Retryable);
    }

    [Fact]
    public void ClassifyText_GenericAuthenticationFailed_IsNotInvalidCredentials()
    {
        var result = ProtonErrorClassifier.ClassifyText("authentication failed: unexpected EOF");
        Assert.NotEqual(ProtonLoginErrorCode.InvalidCredentials, result.Code);
    }

    [Fact]
    public void NormalizeSessionCheckJson_TemporaryNetworkError_StaysRetryable()
    {
        using var doc = JsonDocument.Parse("""
            { "success": false, "valid": false, "code": "NETWORK_ERROR", "retryable": true, "error": "falha temporária" }
            """);

        var result = ProtonErrorClassifier.NormalizeSessionCheckJson(doc.RootElement, "alice");
        Assert.False(result.Valid);
        Assert.Equal(ProtonSessionCheckCode.NetworkError, result.Code);
        Assert.True(result.Retryable);
    }

    [Fact]
    public void NormalizeSessionCheckJson_InvalidSession_IsNotRetryable()
    {
        using var doc = JsonDocument.Parse("""
            { "success": false, "valid": false, "code": "INVALID_SESSION", "retryable": false, "error": "Sessão expirada" }
            """);

        var result = ProtonErrorClassifier.NormalizeSessionCheckJson(doc.RootElement, "alice");
        Assert.False(result.Valid);
        Assert.Equal(ProtonSessionCheckCode.InvalidSession, result.Code);
        Assert.False(result.Retryable);
    }

    [Fact]
    public void NormalizePlanJson_MissingMaxTier_NeverDefaultsToFree()
    {
        using var doc = JsonDocument.Parse("""{ "success": true, "planName": "vpnfree" }""");
        var plan = ProtonErrorClassifier.NormalizePlanJson(doc.RootElement, DateTimeOffset.UtcNow);
        Assert.False(plan.Success);
        Assert.Equal(ProtonPlanStatus.Unknown, plan.Status);
    }

    [Fact]
    public void NormalizePlanJson_TierZeroIsFree_TierTwoIsPremium()
    {
        using var freeDoc = JsonDocument.Parse("""{ "success": true, "maxTier": 0, "planTitle": "Proton Free" }""");
        using var premDoc = JsonDocument.Parse("""{ "success": true, "maxTier": 2, "planTitle": "VPN Plus" }""");

        var free = ProtonErrorClassifier.NormalizePlanJson(freeDoc.RootElement, DateTimeOffset.UtcNow);
        var prem = ProtonErrorClassifier.NormalizePlanJson(premDoc.RootElement, DateTimeOffset.UtcNow);

        Assert.True(free.Success);
        Assert.Equal(ProtonPlanStatus.Free, free.Status);
        Assert.True(prem.Success);
        Assert.Equal(ProtonPlanStatus.Premium, prem.Status);
    }

    [Fact]
    public void TryParseProgressLine_ParsesValidEventAndRejectsUnsafeTokens()
    {
        var line = """GOLIVE_PROGRESS {"phase":"testing","total":6,"tested":2,"succeeded":1,"server":"US-FREE#12","downloadMbps":85.4,"uploadMbps":32.1,"status":"success","errorClass":"bad-token!"}""";
        var progress = ProtonHelperClient.TryParseProgressLine(line);

        Assert.NotNull(progress);
        Assert.Equal("testing", progress!.Phase);
        Assert.Equal(6, progress.Total);
        Assert.Equal(2, progress.Tested);
        Assert.Equal(1, progress.Succeeded);
        Assert.Equal("US-FREE#12", progress.Server);
        Assert.Equal(85.4, progress.DownloadMbps);
        Assert.Null(progress.ErrorClass);
    }

    [Fact]
    public void TryParseLastJsonLine_IgnoresNoiseBeforeFinalJson()
    {
        var stdout = "Some warning line\n{\"partial\":\n{\"success\":true,\"username\":\"alice\"}\n";
        using var doc = ProtonHelperClient.TryParseLastJsonLine(stdout);
        Assert.NotNull(doc);
        Assert.True(doc!.RootElement.GetProperty("success").GetBoolean());
    }
}
