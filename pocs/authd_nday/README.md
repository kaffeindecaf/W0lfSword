# authd_nday — authd rules-engine local root (CVE-2026-112430)

Ported from [hrtowii/authd_nday](https://github.com/hrtowii/authd_nday),
public analysis and PoC for **CVE-2026-112430** (macOS local root, reported to
Apple by ruitong). Upstream has no license file; this copy is a research
reference and is not compiled into the iOS engine.

## Scope

- **macOS only** — component: `authd` (`/usr/libexec/authd`), the Authorization
  Services rules engine, reachable from any local process that can call the
  public `Authorization*` API (SSH sessions qualify; no GUI needed).
- Affected upstream: **macOS 26.5.1** (25F80, Security.framework
  61901.120.67). **Patched in 27.2.**
- Not applicable to iOS: iOS does not ship this macOS authd rules engine. The
  iOS 27.2 device connected to this workspace is unrelated to this CVE.

## Mechanism (from the upstream README)

1. `config.add.` meta-right is class ALLOW, so any signed process may add a
   right. Adding
   `R1 = {class:user, group:admin, shared:true, mechanisms:["builtin:authenticate"]}`
   creates a rule whose only mechanism is authd's own password check, with no
   `...,privileged` fallback.
2. `_parse_environment` sets `credentialsProvided = true` when the client
   supplies any username + password string, before `checkpw_internal` runs, and
   the failure path never revokes it. The password is decoration.
3. `_evaluate_mechanisms` skips plain `builtin:authenticate` when
   `credentialsProvided` is set and the loop was initialised to ALLOW;
   `_evaluate_authentication` fabricates a valid credential for the client-named
   user. One `AuthorizationCopyRights` call requesting
   `[R1, system.privilege.admin]` grants the admin right without a password,
   and `AuthorizationExecuteWithPrivileges` runs a tool as root.

Upstream runtime evidence: uid 503 (`pocnada`) → `euid=0(root)` with the literal
password `definitely-wrong-password`; authd logged
`UID 503 authenticated as user ibarahime (UID 501) for right 'com.evil.poc.r1'`.

## Build / run (macOS)

```bash
clang -framework Security -framework CoreFoundation \
    pocs/authd_nday/poc_authd_ruleskip.c -o /tmp/poc_authd_ruleskip
/tmp/poc_authd_ruleskip <admin-username> "id -u"
# or: ./pocs/authd_nday/poc.sh <admin-username>
```

One grant per login session; re-run from a fresh login session.
