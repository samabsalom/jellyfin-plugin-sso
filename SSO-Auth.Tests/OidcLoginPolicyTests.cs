using System.Collections.Generic;
using System.Security.Claims;
using Jellyfin.Plugin.SSO_Auth.Api;
using Jellyfin.Plugin.SSO_Auth.Config;
using Xunit;

namespace Jellyfin.Plugin.SSO_Auth.Tests;

public class OidcLoginPolicyTests
{
    [Fact]
    public void EvaluateAllowsLoginWithoutRoleRequirement()
    {
        var decision = OidcLoginPolicy.Evaluate(
            new OidConfig(),
            new[]
            {
                new Claim("sub", "subject-123"),
                new Claim("preferred_username", "sam"),
            });

        Assert.True(decision.Valid);
        Assert.Equal("sam", decision.Username);
        Assert.StartsWith("oidc:", decision.CanonicalName);
    }

    [Fact]
    public void EvaluateDeniesLoginWhenRequiredRoleIsMissing()
    {
        var decision = OidcLoginPolicy.Evaluate(
            new OidConfig
            {
                RoleClaim = "groups",
                Roles = new[] { "jellyfin-users" },
            },
            new[]
            {
                new Claim("sub", "subject-123"),
                new Claim("preferred_username", "sam"),
                new Claim("groups", "other-role"),
            });

        Assert.False(decision.Valid);
        Assert.Equal("The user did not have any configured access role.", decision.FailureReason);
    }

    [Fact]
    public void EvaluateGrantsLoginWhenRequiredRoleMatches()
    {
        var decision = OidcLoginPolicy.Evaluate(
            new OidConfig
            {
                RoleClaim = "groups",
                Roles = new[] { "jellyfin-users" },
            },
            new[]
            {
                new Claim("sub", "subject-123"),
                new Claim("preferred_username", "sam"),
                new Claim("groups", "jellyfin-users"),
            });

        Assert.True(decision.Valid);
        Assert.Equal(new[] { "jellyfin-users" }, decision.MatchedAccessRoles);
    }

    [Fact]
    public void EvaluateUsesIssuerAndSubjectForCanonicalIdentity()
    {
        var first = OidcLoginPolicy.Evaluate(
            new OidConfig(),
            new[]
            {
                new Claim("iss", "https://pocket.example.com"),
                new Claim("sub", "same-subject"),
                new Claim("preferred_username", "sam"),
            });
        var second = OidcLoginPolicy.Evaluate(
            new OidConfig(),
            new[]
            {
                new Claim("iss", "https://other.example.com"),
                new Claim("sub", "same-subject"),
                new Claim("preferred_username", "sam"),
            });

        Assert.NotEqual(first.CanonicalName, second.CanonicalName);
    }

    [Fact]
    public void EvaluateUsesConfiguredUsernameClaimForJellyfinUsername()
    {
        var decision = OidcLoginPolicy.Evaluate(
            new OidConfig { DefaultUsernameClaim = "email" },
            new[]
            {
                new Claim("sub", "subject-123"),
                new Claim("preferred_username", "not-used"),
                new Claim("email", "sam@example.com"),
            });

        Assert.Equal("sam@example.com", decision.Username);
    }

    [Fact]
    public void EvaluateDeduplicatesFolderRoleMatches()
    {
        var decision = OidcLoginPolicy.Evaluate(
            new OidConfig
            {
                RoleClaim = "groups",
                EnableFolderRoles = true,
                FolderRoleMapping = new()
                {
                    new FolderRoleMap { Role = "movies", Folders = new List<string> { "folder-a", "folder-a" } },
                    new FolderRoleMap { Role = "tv", Folders = new List<string> { "folder-b" } },
                },
            },
            new[]
            {
                new Claim("sub", "subject-123"),
                new Claim("preferred_username", "sam"),
                new Claim("groups", "movies"),
                new Claim("groups", "movies"),
            });

        Assert.Equal(new[] { "folder-a" }, decision.Folders);
        Assert.Equal(new[] { "movies" }, decision.MatchedFolderRoles);
    }

    [Fact]
    public void EvaluateUsesDefaultFoldersWhenFolderRolesAreDisabled()
    {
        var decision = OidcLoginPolicy.Evaluate(
            new OidConfig
            {
                EnabledFolders = new[] { "folder-a", "folder-b" },
                EnableFolderRoles = false,
            },
            new[]
            {
                new Claim("sub", "subject-123"),
                new Claim("preferred_username", "sam"),
            });

        Assert.Equal(new[] { "folder-a", "folder-b" }, decision.Folders);
    }

    [Fact]
    public void EvaluateAppliesAdminAndLiveTvRoleMappings()
    {
        var decision = OidcLoginPolicy.Evaluate(
            new OidConfig
            {
                RoleClaim = "groups",
                AdminRoles = new[] { "admin" },
                EnableLiveTvRoles = true,
                LiveTvRoles = new[] { "livetv" },
                LiveTvManagementRoles = new[] { "livetv-admin" },
            },
            new[]
            {
                new Claim("sub", "subject-123"),
                new Claim("preferred_username", "sam"),
                new Claim("groups", "admin"),
                new Claim("groups", "livetv"),
            });

        Assert.True(decision.Admin);
        Assert.True(decision.EnableLiveTv);
        Assert.False(decision.EnableLiveTvManagement);
        Assert.Equal(new[] { "admin" }, decision.MatchedAdminRoles);
        Assert.Equal(new[] { "livetv" }, decision.MatchedLiveTvRoles);
        Assert.Empty(decision.MatchedLiveTvManagementRoles);
    }

    [Fact]
    public void EvaluateRequiresUsableIdentity()
    {
        var decision = OidcLoginPolicy.Evaluate(
            new OidConfig { RoleClaim = "groups", Roles = new[] { "jellyfin-users" } },
            new[] { new Claim("groups", "jellyfin-users") });

        Assert.False(decision.Valid);
        Assert.Equal("No usable OIDC identity was found. Expected a subject claim or configured username claim.", decision.FailureReason);
    }

    [Fact]
    public void EvaluateFormatsAvatarUrlFromClaims()
    {
        var decision = OidcLoginPolicy.Evaluate(
            new OidConfig { AvatarUrlFormat = "https://avatar.example.com/@{sub}.png" },
            new[]
            {
                new Claim("sub", "subject-123"),
                new Claim("preferred_username", "sam"),
            });

        Assert.Equal("https://avatar.example.com/subject-123.png", decision.AvatarUrl);
    }
}
