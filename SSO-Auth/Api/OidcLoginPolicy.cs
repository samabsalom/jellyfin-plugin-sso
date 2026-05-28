using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text;
using Jellyfin.Plugin.SSO_Auth.Config;

namespace Jellyfin.Plugin.SSO_Auth.Api;

internal static class OidcLoginPolicy
{
    public static OidcLoginDecision Evaluate(OidConfig config, IEnumerable<Claim> claims)
    {
        ArgumentNullException.ThrowIfNull(config);

        var claimList = claims?.ToList() ?? new List<Claim>();
        var usernameClaim = string.IsNullOrWhiteSpace(config.DefaultUsernameClaim)
            ? "preferred_username"
            : config.DefaultUsernameClaim.Trim();

        var subject = FirstClaimValue(claimList, "sub");
        var issuer = FirstClaimValue(claimList, "iss");
        var username = FirstClaimValue(claimList, usernameClaim) ?? subject;
        var canonicalName = BuildCanonicalName(issuer, subject, username);
        var roles = OidcHelpers.ExtractClaimValues(claimList, config.RoleClaim)
            .Where(role => !string.IsNullOrWhiteSpace(role))
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        var allowedRoles = Clean(config.Roles);
        var matchedAccessRoles = Match(roles, allowedRoles);
        var roleAllowed = allowedRoles.Count == 0 || matchedAccessRoles.Count > 0;
        var hasIdentity = !string.IsNullOrWhiteSpace(canonicalName) && !string.IsNullOrWhiteSpace(username);

        var matchedAdminRoles = Match(roles, Clean(config.AdminRoles));
        var folderDecision = BuildFolderDecision(config, roles);
        var matchedLiveTvRoles = Match(roles, Clean(config.LiveTvRoles));
        var matchedLiveTvManagementRoles = Match(roles, Clean(config.LiveTvManagementRoles));
        var valid = hasIdentity && roleAllowed;

        return new OidcLoginDecision
        {
            Valid = valid,
            FailureReason = BuildFailureReason(hasIdentity, roleAllowed),
            Username = username,
            CanonicalName = canonicalName,
            Subject = subject,
            Issuer = issuer,
            Roles = roles,
            MatchedAccessRoles = matchedAccessRoles.ToArray(),
            Admin = matchedAdminRoles.Count > 0,
            MatchedAdminRoles = matchedAdminRoles.ToArray(),
            Folders = folderDecision.Folders.ToArray(),
            MatchedFolderRoles = folderDecision.MatchedRoles.ToArray(),
            EnableLiveTv = config.EnableLiveTv || (config.EnableLiveTvRoles && matchedLiveTvRoles.Count > 0),
            EnableLiveTvManagement = config.EnableLiveTvManagement || (config.EnableLiveTvRoles && matchedLiveTvManagementRoles.Count > 0),
            MatchedLiveTvRoles = matchedLiveTvRoles.ToArray(),
            MatchedLiveTvManagementRoles = matchedLiveTvManagementRoles.ToArray(),
            AvatarUrl = FormatAvatarUrl(config.AvatarUrlFormat, claimList),
        };
    }

    private static string FirstClaimValue(IEnumerable<Claim> claims, string type)
    {
        if (string.IsNullOrWhiteSpace(type))
        {
            return null;
        }

        return claims.FirstOrDefault(claim => claim.Type == type)?.Value;
    }

    private static IReadOnlyList<string> Clean(IEnumerable<string> values)
    {
        return (values ?? Enumerable.Empty<string>())
            .Select(value => value?.Trim())
            .Where(value => !string.IsNullOrWhiteSpace(value))
            .Distinct(StringComparer.Ordinal)
            .ToArray();
    }

    private static IReadOnlyList<string> Match(IEnumerable<string> roles, IReadOnlyCollection<string> configuredRoles)
    {
        if (configuredRoles.Count == 0)
        {
            return Array.Empty<string>();
        }

        var configured = new HashSet<string>(configuredRoles, StringComparer.Ordinal);
        return roles.Where(configured.Contains).Distinct(StringComparer.Ordinal).ToArray();
    }

    private static (IReadOnlyList<string> Folders, IReadOnlyList<string> MatchedRoles) BuildFolderDecision(OidConfig config, IReadOnlyCollection<string> roles)
    {
        var folders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var matchedRoles = new HashSet<string>(StringComparer.Ordinal);

        if (!config.EnableFolderRoles)
        {
            foreach (var folder in Clean(config.EnabledFolders))
            {
                folders.Add(folder);
            }

            return (folders.ToArray(), matchedRoles.ToArray());
        }

        var roleSet = new HashSet<string>(roles, StringComparer.Ordinal);
        foreach (var mapping in config.FolderRoleMapping ?? Enumerable.Empty<FolderRoleMap>())
        {
            var role = mapping.Role?.Trim();
            if (string.IsNullOrWhiteSpace(role) || !roleSet.Contains(role))
            {
                continue;
            }

            matchedRoles.Add(role);
            foreach (var folder in Clean(mapping.Folders))
            {
                folders.Add(folder);
            }
        }

        return (folders.ToArray(), matchedRoles.ToArray());
    }

    private static string FormatAvatarUrl(string format, IEnumerable<Claim> claims)
    {
        if (string.IsNullOrWhiteSpace(format))
        {
            return null;
        }

        return claims.Aggregate(
            format,
            (current, claim) => current.Contains($"@{{{claim.Type}}}", StringComparison.Ordinal)
                ? current.Replace($"@{{{claim.Type}}}", claim.Value, StringComparison.Ordinal)
                : current);
    }

    private static string BuildCanonicalName(string issuer, string subject, string fallbackUsername)
    {
        if (!string.IsNullOrWhiteSpace(subject))
        {
            var source = string.IsNullOrWhiteSpace(issuer)
                ? subject.Trim()
                : issuer.Trim() + "|" + subject.Trim();
            return "oidc:" + Base64Url(source);
        }

        return string.IsNullOrWhiteSpace(fallbackUsername)
            ? null
            : "username:" + Base64Url(fallbackUsername.Trim());
    }

    private static string Base64Url(string value)
    {
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(value))
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    private static string BuildFailureReason(bool hasIdentity, bool roleAllowed)
    {
        if (!hasIdentity)
        {
            return "No usable OIDC identity was found. Expected a subject claim or configured username claim.";
        }

        if (!roleAllowed)
        {
            return "The user did not have any configured access role.";
        }

        return null;
    }
}

internal sealed class OidcLoginDecision
{
    public bool Valid { get; set; }

    public string FailureReason { get; set; }

    public string Username { get; set; }

    public string CanonicalName { get; set; }

    public string Subject { get; set; }

    public string Issuer { get; set; }

    public IReadOnlyList<string> Roles { get; set; } = Array.Empty<string>();

    public IReadOnlyList<string> MatchedAccessRoles { get; set; } = Array.Empty<string>();

    public bool Admin { get; set; }

    public IReadOnlyList<string> MatchedAdminRoles { get; set; } = Array.Empty<string>();

    public IReadOnlyList<string> Folders { get; set; } = Array.Empty<string>();

    public IReadOnlyList<string> MatchedFolderRoles { get; set; } = Array.Empty<string>();

    public bool EnableLiveTv { get; set; }

    public bool EnableLiveTvManagement { get; set; }

    public IReadOnlyList<string> MatchedLiveTvRoles { get; set; } = Array.Empty<string>();

    public IReadOnlyList<string> MatchedLiveTvManagementRoles { get; set; } = Array.Empty<string>();

    public string AvatarUrl { get; set; }
}
