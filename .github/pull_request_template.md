## Purpose
<!-- What does this change do and why? -->

## Systems / Services Affected
<!-- Which production systems, services, or components does this touch? -->

## Jira Ticket
<!-- If this PR legitimately has no Jira ticket, please set the ticket number to "none" value explicitly. -->
Linked work item: PROJ-

## Risk Rank
<!-- Select the risk level of this change. Drives required testing and rollback rigor per the change-management policy. -->
- [ ] Minimal risk
- [ ] More-than-minimal risk (documented rollback procedure required)

<!-- Briefly note what drives the risk (e.g. customer-facing, data-affecting, infra change). -->

## Testing / Validation Performed
- [ ] Automated tests
- [ ] Staging validation
- [ ] Manual verification
- [ ] CI pipeline passing
<!-- Briefly describe what was tested. -->

## Security Impact Review

Pick one. A trigger applies only by its effect on production, not because the
change touches a file, module or word in a security area.

- [ ] No DSO review needed. Exclusion that applies, or "no trigger applies": ___
- [ ] DSO review required. Trigger(s): ___

Not sure? Pick "DSO review required", name the closest trigger, and add one
line on what is unclear. The DSO's answer is added to the Examples list, so
the same question is not asked twice.

**Defined terms**

- Production: a system in INS-SOP-CHG's scope, and anything that can change
  one: its deploy pipeline, an identity provider it trusts, a network path or
  role trust into it. A change confined to dev or stage is not production
  unless it alters one of those paths.
- Access: which principals (people, roles, service accounts, workloads, third
  parties) may take which actions on which resources. It covers AWS IAM,
  Identity Center, SCPs and resource policies, Kubernetes RBAC, Keycloak and
  Google groups and roles, GitHub organization, team and App permissions, and
  database grants.
- Widen: after the change, some principal can do or reach something it could
  not before. Removing access, renaming, reordering, or a refactor whose
  plan shows the same effective policy does not widen.
- Exposure: a network path from a less trusted zone into a more trusted one:
  the internet, an office or Tailscale network, another VPC or another account
  into production.
- Authentication: how production decides who a caller is: identity providers,
  OIDC and SAML trusts, login and session handling, how credentials and tokens
  are issued and validated, MFA. Not authentication: a new route or feature
  behind unchanged auth middleware, a caller using an existing auth library
  with unchanged configuration, rotating a credential's value without changing
  its scope.
- Secret or key control: who or what can use a key that protects production
  data, or read a production secret. Binding an existing secret to a new
  workload widens it. Rotating a value or renewing a certificate does not.
- Customer data: data a customer uploads, or that identifies a customer or its
  users. Move: a new store, copy, export, recipient or region, or a retention
  change.
- Security tooling: what detects or records security events: CloudTrail,
  GuardDuty, Security Hub, AWS Config, security monitors and audit logs. Weaken:
  disable, narrow coverage, lower severity, mute without an expiry, or shorten
  retention. Adding coverage does not weaken.

**Triggers.** DSO review is required when a change:

1. widens access in production;
2. opens or widens exposure into production;
3. changes authentication in production;
4. widens or weakens secret or key control in production;
5. moves customer data;
6. weakens security tooling.

**Exclusions.** These need no DSO review when no trigger applies: version and
image tag bumps, sizing and scaling, new logs, metrics, monitors or dashboards,
documentation, tests, narrowing access or exposure, and a refactor whose plan
shows no access, exposure, key or tooling change.

**Examples.** David Rohnow adds a ruling to this list.

- A new route behind unchanged auth middleware: no trigger applies.
- Rotating a secret value, or renewing a certificate: no trigger applies.
- Binding an existing secret to a new workload: widens secret or key control.
- A module version bump whose plan adds an IAM action: widens access.
- A version bump whose plan changes no trigger resource: the version-bump
  exclusion applies.

**Rules**

1. A trigger wins over an exclusion.
2. Examples illustrate a term; they do not limit it.
3. The workflow flags by diff pattern. The author decides by effect. A flag
   the author disagrees with gets a one-line reason, not a silent untick.

## Rollback Approach
<!-- How would this be reverted? Required for more-than-minimal-risk changes. -->

## Extra Comments
