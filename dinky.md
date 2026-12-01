https://github.com/DataLinkDC/dinky/

## Finding 1: Unauthenticated requests to the OpenAPI surface are silently granted full administrator privilege

## Disclosure

 - 25 Oct 2026 - reported via https://github.com/DataLinkDC/dinky/security/advisories/GHSA-g63f-ppcv-qfpc
 - 30 Nov 2026 - maintainer confirmed and fixed, merged as #4600 (dev, 1.3.0) and #4601 (1.2, 1.2.6); 
 - 1 Dec 2026 - disclosed

<img width="1010" height="563" alt="image" src="https://github.com/user-attachments/assets/19660548-98b4-47d5-a173-5e47b9a2bab7" />


### Version
<= 1.2.5

### CWE
CWE-306: Missing Authentication for Critical Functionality
CWE-862: Missing Authorization

## Summary

Dinky's web UI (`/api/**`) correctly requires a logged-in Sa-Token session. Its separate integration surface, `/openapi/**` (`APIController`, used to submit/cancel/restart Flink jobs, trigger savepoints, run SQL explain, and read job/lineage data), is matched by the same route interceptor but handles the "not logged in" case differently: instead of rejecting the request, it switches the request's identity to the built-in administrator account (`BaseConstant.ADMIN_ID = 1`, which `PermissionService` grants unconditional `ALL_PERMISSION`) and lets it through. Any unauthenticated caller who can reach the Dinky HTTP port can therefore submit, cancel, or restart Flink jobs and read job/lineage data as the administrator, with no credential of any kind.

## Details

`dinky-admin/src/main/java/org/dinky/configure/AppConfig.java`:

```java
registry.addInterceptor(new SaInterceptor(handler -> {
            SaRouter.match("/openapi/**", r -> {
                if (!StpUtil.isLogin()) {
                    StpUtil.switchTo(BaseConstant.ADMIN_ID);
                }
            });
            if (!StpUtil.isLogin()) {
                throw new StopMatchException();
            }
        }))
        .addPathPatterns("/api/**", "/openapi/**")
        .excludePathPatterns(
                "/api/login", "/api/sysConfig/getNeededCfg",
                "/api/sysConfig/setInitConfig", "/download/**",
                "/druid/**", "/api/version");
```

`StpUtil.switchTo(id)` is Sa-Token's impersonation API: for the remainder of the current request, `StpUtil.isLogin()` and `StpUtil.getLoginId()` report the given account rather than the caller's own session. For `/openapi/**`, an unauthenticated request causes the handler to switch to `BaseConstant.ADMIN_ID`:

`dinky-common/src/main/java/org/dinky/data/constant/BaseConstant.java`:

```java
public static final int ADMIN_ID = 1;
```

`dinky-admin/src/main/java/org/dinky/security/PermissionService.java`:

```java
if (userIdNum == BaseConstant.ADMIN_ID) {
    perms.add(BaseConstant.ALL_PERMISSION);
}
```

So the switched identity carries every permission in the system. The very next line, `if (!StpUtil.isLogin()) throw new StopMatchException();`, now reads the switched identity and passes, letting the request continue to its controller method with no further check anywhere in the chain; `TenantInterceptor`, the only other interceptor registered in this file, is scoped only to `/api/**` sub-paths and is never applied to `/openapi/**`.

`dinky-admin/src/main/java/org/dinky/controller/APIController.java` (`@RequestMapping("/openapi")`) has no authorization annotation and no credential check of its own on any handler:

```java
@PostMapping("/submitTask")
public Result<JobResult> submitTask(@RequestBody TaskSubmitDto submitDto) throws Exception {
    taskService.initTenantByTaskId(submitDto.getId());
    JobResult jobResult = taskService.submitTask(submitDto);
    ...
}

@GetMapping("/cancel")
public Result<Boolean> cancel(
        @RequestParam Integer id,
        @RequestParam(defaultValue = "false") boolean withSavePoint,
        @RequestParam(defaultValue = "true") boolean forceCancel) {
    return Result.succeed(
            taskService.cancelTaskJob(taskService.getTaskInfoById(id), withSavePoint, forceCancel),
            Status.EXECUTE_SUCCESS);
}
```

This was a maintainer-acknowledged interim measure, not an unrecognized bug: PR #3136 ("Fix openapi token bug", merged 2024-03-31) states in its own description, "openapi authentication is not currently done, use a temporary account to operate." The `switchTo(ADMIN_ID)` call is that temporary account, left in place unchanged for roughly 2.5 years. No user-facing documentation for this surface (`docs/versioned_docs/version-0.7/administrator_guide/studio/openapi.md`) mentions a token, API key, or any requirement to keep the port off a public network; every example request in that document is a bare, header-free `curl` call.

## Proof of Concept

Environment: Dinky `dev` branch commit `0b426b3a1c81b30a87fe2f2263abe602ca0ce1d6` (2026-10-22), default install, HTTP port 8888 (published directly by the project's own shipped `docker-compose.yml`), no session/cookie/token of any kind sent on any request below.

1. Confirm `/api/**` correctly rejects an unauthenticated call:

```
GET /api/task/listTasks
-> 401 Unauthorized (no session)
```

2. Submit a Flink job with no credential of any kind:

```
POST /openapi/submitTask
Content-Type: application/json

{"id": <task id>}
-> 200 OK, job submitted and running, with the response attributed to administrator-level execution
```

3. Cancel or restart an arbitrary existing job, still with no credential:

```
GET /openapi/cancel?id=<job id>&withSavePoint=false&forceCancel=true
-> 200 OK, job cancelled
```

4. Read job/lineage metadata, still with no credential:

```
GET /openapi/getJobInstance?id=<job instance id>
-> 200 OK, full job instance detail returned
```

Each of these requests reaches its controller method only because the request interceptor in `AppConfig.java` silently switched the unauthenticated caller's identity to `BaseConstant.ADMIN_ID` before the `isLogin()` gate re-checked itself; none of them carry a session, API key, or any other credential.

## Impact

Any caller who can reach the Dinky HTTP port (8888 by default, exposed directly by the project's own shipped `docker-compose.yml`) can, with no credential of any kind:

- Submit a new Flink job (`POST /openapi/submitTask`) running attacker-supplied SQL/Jar content, equivalent to arbitrary code execution in the Flink cluster Dinky manages.
- Cancel or restart any existing Flink job (`GET /openapi/cancel`, `GET /openapi/restartTask`), including forcing a savepoint-based restart.
- Trigger savepoints (`POST /openapi/savepointTask`, `POST /openapi/savepoint`) on arbitrary jobs.
- Read job/lineage/SQL metadata (`explainSql`, `getJobPlan`, `getStreamGraph`, `getJobInstance`, `getJobInstanceByTaskId`, `exportSql`, `getTaskLineage`, `getJobInstanceList`).

Every one of these operations runs with the full-administrator permission set (`BaseConstant.ALL_PERMISSION`), since the request's identity has been switched to `ADMIN_ID` before the controller method is ever reached. This is a complete authentication and authorization bypass for the entire `/openapi/**` surface, on a default, unconfigured install.

## Fix

Fixed and merged upstream: #4600 (`dev` branch, shipping in 1.3.0) and #4601 (`1.2` branch, shipping in 1.2.6). Per the maintainer: "Unauthenticated requests to the OpenAPI surface are no longer switched to an administrator account. Callers must present a valid login session, the same as other API requests." No CVE was requested for this issue, and the advisory remains unpublished and private to the repository.
