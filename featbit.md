https://github.com/featbit/featbit

# Cross-organization IDOR on environment/feature-flag/SDK-key endpoints (CWE-862 / CWE-639)

**Affected versions < 6.1.3**

## Summary

FeatBit's backend API server computes the "resource name" (RN) used for every authorization check on a project, environment, feature flag, or segment purely from that resource's own `key` strings (e.g. `project/{projectKey}:env/{envKey}`), with no organization identifier anywhere in the string. The built-in Owner, Administrator, and Developer policies that every organization member is assigned grant wildcard resource patterns (`*`, `project/*`, `project/*:env/*`) with no organization scoping either. Because the `envId`/`projectId` route parameters are looked up directly against the database with no check that the resource belongs to the organization named in the request's `Organization` header, any authenticated user who is a member of any organization on the instance (even an organization they created themselves, via the Owner role automatically granted to its creator) can read and modify any other organization's projects, environments, SDK/server keys, and feature flags simply by supplying that organization's GUIDs in the URL. This is a complete break of tenant/organization isolation: broken object-level authorization (IDOR) on every `envId`/`projectId`-scoped endpoint in the API.

## Details

`ApiControllerBase.OrgId` resolves the "current organization" purely from a client-supplied `Organization` request header (`Api/HttpRequestExtensions.cs`, `OrganizationId()`), with no server-side binding to the resource being accessed. `RequestPermissions.GetAsync` then fetches the caller's policy statements for that header-supplied organization id via `memberService.GetPermissionsAsync(organizationId, userId)`, which correctly checks that the user is a member of the organization in the header, but the statements it returns are the organization's assigned built-in or custom policies, and the built-in ones (seeded in `infra/postgresql/docker-entrypoint-initdb.d/v0.0.0.sql`) use resource patterns such as:

- Owner: `resourceType: '*'`, `resources: ['*']`
- Administrator: includes `resources: ['project/*']`, `resources: ['project/*:env/*']`
- Developer: includes `resources: ['project/*']`

None of these patterns include the organization at all.

Separately, `DefaultPermissionChecker.IsGrantedAsync` (`Api/Authorization/DefaultPermissionChecker.cs`) computes the resource RN to check the statements against by looking up the `envId`/`projectId`/`key` route values directly in the database (`IResourceService.GetEnvRnAsync`, `GetProjectRnAsync`, `GetFlagRnAsync`, `GetSegmentRnAsync`, implemented in `Infrastructure/Services/EntityFrameworkCore/ResourceService.cs`), with no filter on organization id at all:

```csharp
public async Task<string?> GetEnvRnAsync(Guid envId)
{
    var query =
        from env in QueryableOf<Environment>()
        join project in QueryableOf<Project>() on env.ProjectId equals project.Id
        where env.Id == envId
        select new { projectKey = project.Key, envKey = env.Key };

    var data = await query.FirstOrDefaultAsync();
    return data == null ? null : RN.ForEnv(data.projectKey, data.envKey);
}
```

`RN.ForEnv` (`Domain/Resources/RN.cs`) is `$"project/{projectKey}:env/{envKey}"`, again with no organization component. The resulting RN is then matched against the caller's statements (fetched for the organization in the request header) using `PolicyHelper.IsAllowed`. Since the built-in policies use wildcard resource patterns with no organization segment, an environment/project/flag belonging to a completely different organization produces an RN that still matches the wildcard, and the request is allowed.

The practical effect: a user who is a member of Organization A (even as the sole owner of a brand-new organization they created themselves) can access Organization B's environments, SDK/server keys, and feature flags by ID, even though they have never been added to Organization B and the UI would never show them Organization B's data. This affects, at minimum, every endpoint gated by `[Authorize(Permissions.CanAccessEnv)]` or the project/flag/segment equivalents, including:

- `GET /api/v{v}/projects/{projectId}/envs/{envId}`, returns the environment's SDK server key and client key in plaintext.
- `GET /api/v{v}/envs/{envId}/feature-flags` and `GET /api/v{v}/envs/{envId}/feature-flags/{key}`, returns full feature flag definitions including targeting rules.
- `PUT /api/v{v}/envs/{envId}/feature-flags/{key}/toggle/{status}` (and the other `PUT`/`PATCH` flag-mutation endpoints: `/targeting`, `/variations`, `/general`, `/archive`, `/restore`, etc.), allows the attacker to change the flag's live state.
- The same code path (`GetSegmentRnAsync`) governs `/api/v{v}/envs/{envId}/segments/*`, so environment-specific user-segment definitions are exposed through the identical mechanism.

## Steps To Reproduce

Environment: FeatBit built from `docker-compose-standard.yml` at commit `bf4b911aadf2ad130345084d4e9712ef53f0ec39`, images `featbit/featbit-api-server:latest`, `featbit/featbit-evaluation-server:latest`, `featbit/featbit-ui:latest`, backed by the bundled Postgres/Redis containers.

1. Logged in as the default seeded user (`test@featbit.com`), a member of exactly one organization, the seeded "playground" org.

2. Onboarded that organization through the API to create "ProjectA" with Dev/Prod environments, and created a feature flag in it, confirming the normal, licensed single-org workflow works as expected.

3. Confirmed self-service creation of a second organization is blocked on this edition (`POST /api/v1/organizations` returns `403 {"success":false,"errors":["Forbidden"]}`, gated by `[Authorize(LicenseFeatures.MultiOrg)]`). To exercise the same authorization code path against a separate tenant without a MultiOrg license, seeded a second organization directly in the container's own Postgres volume, with its own user who has no membership in the first organization at all: an Organization "OrgB-Victim" with its own Project "ProjectB-Confidential", an environment "Prod" with secrets `ORGB-SECRET-SERVER-KEY-DO-NOT-LEAK` / `ORGB-SECRET-CLIENT-KEY-DO-NOT-LEAK`, and an enabled feature flag `orgb-secret-flag` ("OrgB-Secret-Rollout", description "confidential victim rollout plan"). Confirmed directly in Postgres that the attacking user has zero rows in `organization_users` for OrgB.

4. As the unrelated, unprivileged attacker (their own organization's JWT and `Organization` header, never OrgB's), issued HTTP requests naming OrgB's project/environment/flag GUIDs:

   Read OrgB's environment, including its SDK server/client keys:
   ```
   curl -s "http://localhost:5000/api/v1/projects/<ProjectB-id>/envs/<EnvB-id>" \
     -H "Authorization: Bearer <OrgA token>" \
     -H "Workspace: <workspace-id>" \
     -H "Organization: <OrgA-id>"
   ```
   Response: `HTTP 200`, `"secrets":[{"name":"Server Key",...,"value":"ORGB-SECRET-SERVER-KEY-DO-NOT-LEAK"},{"name":"Client Key",...,"value":"ORGB-SECRET-CLIENT-KEY-DO-NOT-LEAK"}]`.

   Read OrgB's feature flag list and flag detail: both returned `HTTP 200` with OrgB's full flag name, description ("confidential victim rollout plan"), key, and variations.

   Modify OrgB's flag state (write, not just read):
   ```
   curl -s -X PUT "http://localhost:5000/api/v1/envs/<EnvB-id>/feature-flags/orgb-secret-flag/toggle/false" \
     -H "Authorization: Bearer <OrgA token>" -H "Workspace: <workspace-id>" -H "Organization: <OrgA-id>" \
     -H "Content-Type: application/json" -d '{"comment":"cross-org pwn test"}'
   ```
   Response: `HTTP 200`, `{"success":true,...}`. Re-reading the flag immediately after confirmed `"isEnabled": false` (it had been `true`), showing the attacker, using only their own organization's membership, flipped a live feature flag belonging to an organization they are not a member of.

5. Repeated the read of the flag to confirm the state change persisted and was not a transient/no-op response.

## Impact

Any authenticated FeatBit user, including a user who only has an account because they created their own, unrelated organization, with no special privilege beyond the default Owner role automatically granted to the creator of any organization, can read and write any other organization's data on the same FeatBit instance, by ID, with no org membership check binding the resource being accessed to the organization claimed in the request. Concretely, on any instance where more than one organization exists (the intended configuration for FeatBit's own Pro/Cloud multi-org offering, and for any self-hosted deployment that uses or has ever used a MultiOrg license):

- Full disclosure of any environment's SDK server key and client key, which are themselves credentials that permit full read (and, for server keys, evaluation and flag-state) access to that environment through FeatBit's SDK-facing evaluation server.
- Full disclosure of feature flag definitions, including names, descriptions, variation values, and targeting configuration, which routinely encode confidential business logic (rollout plans, kill switches, pricing experiments) and can include user-segment targeting criteria.
- Full write access to toggle, retarget, archive/restore, or otherwise reconfigure any other organization's feature flags, which directly controls what that organization's own production application serves to its end users.
- The same authorization code path governs environment-specific segments, so user-segment definitions are exposed through the identical mechanism.

This is a complete break of multi-tenant isolation requiring only an unprivileged account on the same instance, not any access to the victim account: broken object-level authorization / IDOR (CWE-639, CWE-862) reachable on essentially every `projectId`/`envId`-scoped endpoint in the API.

CVSS 3.1: AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H = 8.8 (High)
CWE-639: Authorization Bypass Through User-Controlled Key
CWE-862: Missing Authorization

## Disclosure
 - 30 Oct 2026 - opened https://github.com/featbit/featbit/security/advisories/GHSA-3h6f-79j7-4fmp
 - fixed in v6.1.3, [PR #1120](https://github.com/featbit/featbit/pull/1120)

<img width="1217" height="1010" alt="image" src="images/featbit-advisory-overview.png" />
<img width="896" height="703" alt="image" src="images/featbit-fix-resolution.png" />
