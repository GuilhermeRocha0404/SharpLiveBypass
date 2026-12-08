using SharpLiveBypass.Core.Settings;
using SharpLiveBypass.Core.Updates;

namespace SharpLiveBypass.Tests;

public sealed class UpdateChannelPolicyTests
{
    [Fact]
    public void RepositoryUrl_PointsExclusivelyToSharpLiveBypassFork()
    {
        Assert.Equal("https://github.com/GuilhermeRocha0404/SharpLiveBypass", UpdateChannelPolicy.RepositoryUrl);
        Assert.True(UpdateChannelPolicy.IsRepositoryUrlAllowed(UpdateChannelPolicy.RepositoryUrl));
        Assert.False(UpdateChannelPolicy.IsRepositoryUrlAllowed("https://github.com/bezumiya/GoLiveBypass"));
        Assert.False(UpdateChannelPolicy.IsRepositoryUrlAllowed("http://github.com/GuilhermeRocha0404/SharpLiveBypass"));
        Assert.False(UpdateChannelPolicy.IsRepositoryUrlAllowed("https://evil.example/GuilhermeRocha0404/SharpLiveBypass"));
    }

    [Fact]
    public void IncludePrereleases_EnabledOnlyForBetaChannel()
    {
        Assert.False(UpdateChannelPolicy.IncludePrereleases(UpdateChannel.Stable));
        Assert.True(UpdateChannelPolicy.IncludePrereleases(UpdateChannel.Beta));
    }
}
