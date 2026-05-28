using System;
using System.Linq;
using System.Net.Http;
using System.Security.Claims;
using System.Text;
using System.Threading.Tasks;
using Jellyfin.Plugin.SSO_Auth.Api;
using Xunit;

namespace Jellyfin.Plugin.SSO_Auth.Tests;

public class OidcHelpersTests
{
    [Theory]
    [InlineData("https://id.example.com", "https://id.example.com")]
    [InlineData("https://id.example.com/", "https://id.example.com")]
    [InlineData("https://id.example.com/.well-known/openid-configuration", "https://id.example.com")]
    public void NormalizeAuthorityReturnsIssuerBase(string endpoint, string expected)
    {
        Assert.Equal(expected, OidcHelpers.NormalizeAuthority(endpoint));
    }

    [Fact]
    public void BuildScopeAlwaysIncludesOpenIdAndProfile()
    {
        Assert.Equal("openid profile", OidcHelpers.BuildScope(null));
    }

    [Fact]
    public void BuildScopeDeduplicatesAndSplitsConfiguredScopes()
    {
        var scope = OidcHelpers.BuildScope(new[] { "openid", "email groups", "profile,email" });

        Assert.Equal("openid profile email groups", scope);
    }

    [Fact]
    public void ExtractClaimValuesReadsRepeatedSimpleClaims()
    {
        var claims = new[]
        {
            new Claim("groups", "users"),
            new Claim("groups", "admin"),
        };

        Assert.Equal(new[] { "users", "admin" }, OidcHelpers.ExtractClaimValues(claims, "groups"));
    }

    [Fact]
    public void ExtractClaimValuesReadsJsonArrayClaim()
    {
        var claims = new[] { new Claim("groups", "[\"users\",\"admin\"]") };

        Assert.Equal(new[] { "users", "admin" }, OidcHelpers.ExtractClaimValues(claims, "groups"));
    }

    [Fact]
    public void ExtractClaimValuesReadsNestedJsonArrayClaim()
    {
        var claims = new[] { new Claim("realm_access", "{\"roles\":[\"users\",\"admin\"]}") };

        Assert.Equal(new[] { "users", "admin" }, OidcHelpers.ExtractClaimValues(claims, "realm_access.roles"));
    }

    [Fact]
    public void ExtractClaimValuesSupportsEscapedDotsInClaimNames()
    {
        var claims = new[] { new Claim("realm.access", "{\"roles\":[\"users\"]}") };

        Assert.Equal(new[] { "users" }, OidcHelpers.ExtractClaimValues(claims, @"realm\.access.roles"));
    }

    [Fact]
    public void ExtractClaimValuesReturnsEmptyForMissingNestedClaim()
    {
        var claims = new[] { new Claim("realm_access", "{\"roles\":[\"users\"]}") };

        Assert.Empty(OidcHelpers.ExtractClaimValues(claims, "realm_access.groups"));
    }

    [Fact]
    public async Task LoadAvatarAsyncReadsBase64DataUrl()
    {
        var bytes = Encoding.UTF8.GetBytes("fake-png");
        var url = "data:image/png;base64," + Convert.ToBase64String(bytes);

        var avatar = await OidcHelpers.LoadAvatarAsync(url, new HttpClient());

        Assert.Equal("image/png", avatar.ContentType);
        Assert.Equal(bytes, avatar.Stream.ToArray());
    }
}
