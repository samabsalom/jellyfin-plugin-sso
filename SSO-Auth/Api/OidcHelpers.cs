using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Security.Claims;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Newtonsoft.Json.Linq;

namespace Jellyfin.Plugin.SSO_Auth.Api;

internal static class OidcHelpers
{
    public static string NormalizeAuthority(string oidEndpoint)
    {
        if (string.IsNullOrWhiteSpace(oidEndpoint))
        {
            throw new ArgumentException("OpenID endpoint is required.");
        }

        var authority = oidEndpoint.Trim().TrimEnd('/');
        const string DiscoverySuffix = "/.well-known/openid-configuration";
        if (authority.EndsWith(DiscoverySuffix, StringComparison.OrdinalIgnoreCase))
        {
            authority = authority[..^DiscoverySuffix.Length];
        }

        return authority;
    }

    public static string BuildScope(IEnumerable<string> configuredScopes)
    {
        var scopes = new[] { "openid", "profile" }
            .Concat(configuredScopes ?? Enumerable.Empty<string>())
            .SelectMany(scope => (scope ?? string.Empty).Split(new[] { ' ', ',' }, StringSplitOptions.RemoveEmptyEntries))
            .Select(scope => scope.Trim())
            .Where(scope => !string.IsNullOrWhiteSpace(scope))
            .Distinct(StringComparer.OrdinalIgnoreCase);

        return string.Join(" ", scopes);
    }

    public static IReadOnlyList<string> ExtractClaimValues(IEnumerable<Claim> claims, string claimPath)
    {
        if (string.IsNullOrWhiteSpace(claimPath))
        {
            return Array.Empty<string>();
        }

        var segments = Regex.Split(claimPath.Trim(), "(?<!\\\\)\\.")
            .Select(segment => segment.Replace("\\.", "."))
            .Where(segment => !string.IsNullOrWhiteSpace(segment))
            .ToArray();
        if (segments.Length == 0)
        {
            return Array.Empty<string>();
        }

        var values = new List<string>();
        foreach (var claim in claims.Where(claim => claim.Type == segments[0]))
        {
            values.AddRange(ExtractFromClaimValue(claim.Value, segments.Skip(1)));
        }

        return values;
    }

    public static async Task<(MemoryStream Stream, string ContentType)> LoadAvatarAsync(string avatarUrl, HttpClient client)
    {
        if (avatarUrl.StartsWith("data:", StringComparison.OrdinalIgnoreCase))
        {
            var separatorIndex = avatarUrl.IndexOf(',', StringComparison.Ordinal);
            if (separatorIndex < 0)
            {
                throw new ArgumentException("Avatar data URL is missing payload separator.");
            }

            var metadata = avatarUrl[5..separatorIndex];
            var payload = avatarUrl[(separatorIndex + 1)..];
            var dataUrlContentType = metadata.Split(';', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? string.Empty;
            if (!dataUrlContentType.StartsWith("image/", StringComparison.OrdinalIgnoreCase))
            {
                throw new ArgumentException("Avatar data URL content type is not an image: " + dataUrlContentType);
            }

            var bytes = metadata.Contains(";base64", StringComparison.OrdinalIgnoreCase)
                ? Convert.FromBase64String(payload)
                : Encoding.UTF8.GetBytes(Uri.UnescapeDataString(payload));
            return (new MemoryStream(bytes), dataUrlContentType);
        }

        using var avatarResponse = await client.GetAsync(avatarUrl).ConfigureAwait(false);
        avatarResponse.EnsureSuccessStatusCode();
        var contentType = avatarResponse.Content.Headers.ContentType?.MediaType ?? string.Empty;
        if (!contentType.StartsWith("image/", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Content type of avatar URL is not an image, got: " + contentType);
        }

        return (new MemoryStream(await avatarResponse.Content.ReadAsByteArrayAsync().ConfigureAwait(false)), contentType);
    }

    public static string FirstForwardedHeader(IHeaderDictionary headers, string name)
    {
        var raw = headers[name].FirstOrDefault();
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        return raw.Split(',')[0].Trim();
    }

    private static IEnumerable<string> ExtractFromClaimValue(string claimValue, IEnumerable<string> nestedSegments)
    {
        var segments = nestedSegments.ToArray();
        if (segments.Length == 0)
        {
            return ExtractScalarOrArray(claimValue);
        }

        try
        {
            var token = JToken.Parse(claimValue);
            foreach (var segment in segments)
            {
                token = token?[segment];
            }

            return ExtractTokenValues(token);
        }
        catch
        {
            return Array.Empty<string>();
        }
    }

    private static IEnumerable<string> ExtractScalarOrArray(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return Array.Empty<string>();
        }

        try
        {
            return ExtractTokenValues(JToken.Parse(value));
        }
        catch
        {
            return new[] { value };
        }
    }

    private static IEnumerable<string> ExtractTokenValues(JToken token)
    {
        if (token is null || token.Type == JTokenType.Null)
        {
            return Array.Empty<string>();
        }

        if (token is JArray array)
        {
            return array.SelectMany(ExtractTokenValues);
        }

        return new[] { token.ToString() };
    }
}
