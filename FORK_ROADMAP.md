# Fork Roadmap

This fork aims to make Jellyfin SSO reliable for Jellyfin 10.11+ and simple to run with Pocket ID.

## Immediate Focus

- Keep Jellyfin 10.11 / .NET 9 compatibility current.
- Treat Pocket ID as a first-class OIDC provider with correct issuer, groups, username, and avatar guidance.
- Improve reverse-proxy behaviour by respecting forwarded scheme, host, and port headers.
- Make OIDC defaults safe: always request `openid profile`, tolerate empty scope config, and accept pasted discovery URLs by normalising them to the issuer base.
- Improve diagnostics for failed OIDC login, role mapping, username creation, linking, and avatar updates.

## Quality Bar

- Add a repeatable Docker-based build path so maintainers do not need local .NET installation.
- Keep focused unit tests around URL construction, OIDC scope building, authority normalisation, claim/role extraction, username sanitisation, and avatar handling.
- Keep the login/RBAC decision logic testable outside Jellyfin so GUI previews and real logins use the same code path.
- Keep production install steps separate from development build steps.
- Do not require Jellyfin restarts during development; package and install only when explicitly testing a release.

## Next Code Targets

- Add configurable username sanitisation so providers can emit emails or names with characters Jellyfin rejects.
- Improve linking safety so SSO linking does not unexpectedly overwrite existing local permissions.
- Extend the GUI preview into a guided setup wizard with discovery checks, callback URL copy buttons, and claim examples.
- Add clearer user-facing error pages for expired state, invalid role membership, bad issuer URL, and reverse-proxy callback mismatch.

## Completed In This Fork

- Replaced ad-hoc OIDC role claim traversal with tested helpers supporting arrays, nested JSON objects, escaped dots, and repeated claims.
- Added a tested OIDC login decision policy for access roles, admin roles, folder roles, Live TV roles, avatar URL formatting, display usernames, and stable canonical identities.
- Added an admin-only OIDC claim preview endpoint and Jellyfin admin-page preview UI so an administrator can paste sample claims and see exactly what the plugin would do.
- Switched OIDC account links to route-safe canonical identities derived from issuer/subject when available, while still creating Jellyfin users with the configured display username claim.
- Added Pocket ID GUI defaults and a callback URL helper so the core Pocket ID setup no longer requires copying YAML/API examples.

## Release Shape

- Publish a fork manifest for testing builds.
- Use semantic versions distinct from upstream, for example `4.1.0-pocketid.1`.
- Keep upstream GPL-3.0 license and attribution.
