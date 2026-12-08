using SharpLiveBypass.Core;
using SharpLiveBypass.Core.Proton;

namespace SharpLiveBypass.Tests;

public sealed class ProtonRuntimeManagerTests : IDisposable
{
    private readonly string _tempRoot;

    public ProtonRuntimeManagerTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"slb-runtime-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    [Fact]
    public void TryParseManifest_ValidJson_Succeeds()
    {
        var sha = new string('a', 64);
        var json = $$"""
            {
              "version": "0.2.0",
              "assets": {
                "win32-x64": {
                  "asset": "proton-confgen-0.2.0-win-x64.exe",
                  "sha256": "{{sha}}"
                }
              }
            }
            """;

        Assert.True(ProtonRuntimeManager.TryParseManifest(json, out var manifest));
        Assert.NotNull(manifest);
        Assert.Equal("0.2.0", manifest!.Version);
        Assert.Equal(sha, manifest.Win32X64.Sha256);
    }

    [Fact]
    public void TryParseManifest_RejectsPathTraversalOrBadHash()
    {
        var badAsset = """{"version":"0.2.0","assets":{"win32-x64":{"asset":"../evil.exe","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}""";
        var badHash = """{"version":"0.2.0","assets":{"win32-x64":{"asset":"proton.exe","sha256":"not-a-sha"}}}""";

        Assert.False(ProtonRuntimeManager.TryParseManifest(badAsset, out _));
        Assert.False(ProtonRuntimeManager.TryParseManifest(badHash, out _));
    }

    [Theory]
    [InlineData("github.com", true)]
    [InlineData("objects.githubusercontent.com", true)]
    [InlineData("release-assets.githubusercontent.com", true)]
    [InlineData("evil.com", false)]
    [InlineData("github.com.evil.com", false)]
    public void IsAllowedDownloadHost_StrictGitHubAllowlist(string host, bool expected)
    {
        Assert.Equal(expected, ProtonRuntimeManager.IsAllowedDownloadHost(host));
    }

    [Fact]
    public async Task EnsureHelperExecutableAsync_RejectsCorruptedSha256WhenManifestMatchesVersion()
    {
        var appDir = Path.Combine(_tempRoot, "app");
        var extraDir = Path.Combine(appDir, "extra", "proton-confgen");
        Directory.CreateDirectory(extraDir);

        var fakeExe = Path.Combine(extraDir, "proton-confgen.exe");
        await File.WriteAllTextAsync(fakeExe, "corrupted-bytes");

        var wrongSha = new string('0', 64);
        var manifestJson = $$"""
            {
              "version": "0.2.0",
              "assets": {
                "win32-x64": {
                  "asset": "proton-confgen-0.2.0-win-x64.exe",
                  "sha256": "{{wrongSha}}"
                }
              }
            }
            """;
        await File.WriteAllTextAsync(Path.Combine(extraDir, "proton-confgen-manifest.json"), manifestJson);

        var paths = new AppPaths(Path.Combine(_tempRoot, "local"));
        var manager = new ProtonRuntimeManager(paths, appVersion: "0.2.0", appBaseDirectory: appDir);

        // Must NOT return the corrupted binary; falls through to repair download which fails offline/404.
        await Assert.ThrowsAnyAsync<Exception>(() => manager.EnsureHelperExecutableAsync());
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); } catch { }
    }
}
