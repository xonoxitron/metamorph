# Cloud and identity: the control plane is the target

Modern estates are identity-first. A valid role, token, or service principal is often worth
more than a kernel exploit, and it is logged in a different place. This playbook covers AWS,
Azure, GCP, Kubernetes, SaaS identity, CI/CD identity, and the tradecraft that turns a
permission mistake into an objective.

Use it in Stage **M** when the target is a cloud-native service or an identity provider, and
in Stage **P** for cloud-native persistence and exfiltration.

---

## 1. Recon before credentials

| Question | Source | Signal |
|---|---|---|
| Which provider? | DNS, IP ranges, error pages, storage names | AWS, Azure, GCP, OCI, Alibaba |
| Which identity provider? | login portal, `/.well-known/openid-configuration`, MX | Entra ID, Okta, Google, Ping |
| Which region and account? | instance metadata, ARNs, resource IDs | blast radius and logging |
| Which workloads? | buckets, functions, queues, clusters | data and compute targets |
| Which CI/CD? | GitHub orgs, runner names, artifact registries | build-system access |
| Which SaaS? | SSO apps, OAuth grants, API docs | token theft opportunities |

Public storage is still the cheapest finding: bucket and blob enumeration, `storage.googleapis.com`,
Azure blob names, and CDN origins.

---

## 2. Instance metadata

| Provider | Endpoint | Notes |
|---|---|---|
| AWS | `http://169.254.169.254/latest/meta-data/` | IMDSv2 requires a token; IMDSv1 is a one-request win |
| AWS ECS | `http://169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` | task role credentials (requires reading the relative URI from env) |
| AWS EKS Pod Identity | `http://169.254.170.23/v1/credentials` | requires `Authorization` header with the projected pod identity token |
| Azure | `http://169.254.169.254/metadata/instance?api-version=...` | requires `Metadata: true` |
| GCP | `http://metadata.google.internal/computeMetadata/v1/` | requires `Metadata-Flavor: Google` |
| DigitalOcean | `http://169.254.169.254/metadata/v1/` | simple JSON |
| Kubernetes | service account token mount | projected token with audience |

SSRF to metadata is still a top finding. Prove data return, not just a hit. IMDSv2, hop-limit
enforcement, and metadata proxies are the controls; test whether they are actually enforced.

---

## 3. AWS paths

| Path | Mechanism | Impact |
|---|---|---|
| `iam:PassRole` + compute | launch an instance or function with a role | role credentials on a new workload |
| `iam:CreatePolicyVersion` | new default policy version | immediate privilege |
| `iam:AttachUserPolicy` | attach admin policy | direct privilege |
| `sts:AssumeRole` chain | hop across roles | cross-account access |
| OIDC trust | trust a CI provider or arbitrary subject | token exchange to role |
| SSM SendCommand | run commands on instances | fleet-wide execution |
| Lambda update | replace function code | persistence and execution |
| CloudFormation drift | modify stack resources | infrastructure persistence |
| S3 bucket policy | cross-account read/write | data access |
| Secrets Manager/SSM Parameter | read secrets | credential material |

Enumerate permissions with the identity itself (`sts:GetCallerIdentity`, `iam:SimulatePrincipalPolicy`,
`iam:ListAttached*`). Authorization details in CloudTrail tell you what was allowed.

---

## 4. Azure and Entra ID

| Path | Mechanism | Impact |
|---|---|---|
| Role assignment | `Owner`/`Contributor` at scope | subscription control |
| Managed identity | IMDS token for a resource | resource-level access |
| Service principal secret | app registration credential | persistent identity |
| Entra ID role | `Global Administrator`, `Privileged Role Administrator` | tenant control |
| OAuth consent | illicit consent grant | mailbox and Graph access |
| Device code phishing | user completes auth on attacker device | tokens and refresh tokens |
| Token theft | PRT, refresh token, access token | MFA bypass |
| Azure AD Connect (legacy) | sync account and `MSOL_` account (superseded by Entra Cloud Sync) | on-prem to cloud pivot on legacy hybrid estates |
| Key Vault RBAC / access policy | secret read (RBAC preferred; access policies legacy) | credential material |
| Automation account runbook | code execution | persistence |

Entra ID logs: sign-in logs, audit logs, provisioning logs, and `MicrosoftGraphActivityLogs`.
Know which are enabled and exported before you act.

---

## 5. GCP

| Path | Mechanism | Impact |
|---|---|---|
| `roles/iam.serviceAccountTokenCreator` | mint tokens for a service account | impersonation |
| `setIamPolicy` | grant roles | privilege |
| metadata server | service account token | workload identity |
| Cloud Functions/Scheduler | deploy or modify | execution and persistence |
| Storage ACL | bucket read/write | data |
| Workload Identity Federation | trust an external OIDC subject | cross-cloud access |

GCP audit logs (`Admin Activity`, `Data Access`) are off by default for data reads in many
projects. Data Access logs are the coverage gap to check.

---

## 6. Kubernetes

| Surface | Technique | Notes |
|---|---|---|
| RBAC | wildcard verbs, `escalate`, `bind`, `impersonate` | check aggregated roles |
| Service account token | projected token, legacy secret | audience and expiry |
| Kubelet API | `10250` exec, logs, metrics | often unauthenticated internally |
| etcd | direct read of secrets | control-plane access |
| Admission webhook | mutate pods, inject sidecars | cluster persistence |
| Node access | `hostPath`, privileged pod, `containerd.sock` / `cri-o.sock` (`docker.sock` removed in K8s 1.24) | node and cluster escape |
| Cloud identity | IRSA, workload identity | pivot to the cloud account |
| Image registry | tag mutation, unsigned images | supply-chain persistence |

Check for `automountServiceAccountToken`, default service accounts with permissions, and
namespaces with permissive network policies.

---

## 7. SaaS and identity tradecraft

- Device-code phishing: register an app, request a device code, send the user to the real
  Microsoft/Google page, receive tokens.
- Illicit consent: an app requests mail or file scopes; the user grants; refresh tokens follow.
- SAML forgery: with the IdP signing key, mint assertions for any user (Golden SAML).
- OAuth app persistence: a confidential client with `Mail.Read` survives password resets.
- Token replay: access tokens are bearer; refresh tokens are long-lived and often unmonitored.
- Help-desk reset: social engineering the reset flow beats breaking MFA.

Controls to test: conditional access, token protection (Entra Token Protection), Device
Bound Session Credentials (DBSC), Passkeys / FIDO2, Continuous Access Evaluation (CAE),
consent policies, app governance, and whether refresh tokens are revoked on password change.

---

## 8. Persistence and exfiltration

| Cloud persistence | Exfil channel |
|---|---|
| IAM role/user with a trust policy | object storage |
| Lambda/Function with a trigger | SaaS API (mail, drive, chat) |
| OAuth application and consent | database snapshots to a bucket |
| Service principal credential | CI artifact upload |
| Automation runbook/webhook | DNS or HTTPS to a cover domain |
| Kubernetes admission webhook | container registry |
| Federation trust to an external IdP | backup or log export |

Exfil rule: use the plane the business already uses. A large S3 transfer is normal on a data
team; a 50 GB upload from a finance role is not.

---

## 9. Logging and detection

| Provider | Logs that matter | Common gap |
|---|---|---|
| AWS | CloudTrail management + data events, VPC flow, GuardDuty | data events off in many buckets |
| Azure | Entra sign-in/audit, Activity Log, Defender for Cloud | Graph activity logs not exported |
| GCP | Admin Activity, Data Access, VPC flow | data access off by default |
| Kubernetes | audit policy, admission controller logs | audit level too low |
| SaaS | unified audit log, IdP system log | retention too short |

Before acting, ask: which logs are enabled, where do they go, and what is the retention? A
path that avoids data-plane logs is often better than a louder one with more privilege.

---

## 10. Lab and safe practice

- AWS: `cloudgoat`, `flaws.cloud`, LocalStack for IAM logic.
- Azure: a personal tenant with a break-glass account; Entra ID audit export.
- GCP: a throwaway project with audit logs on.
- Kubernetes: `kind` or `k3s`, plus an admission webhook exercise.
- CI: a private repository with OIDC federation to a sandbox role.
- Always scope credentials to the lab account and rotate after the run.

---

## 11. Checklist

- [ ] Provider, region, account, and identity provider identified.
- [ ] Metadata reachability tested (SSRF, workload identity, IMDSv2).
- [ ] Effective permissions enumerated, not guessed.
- [ ] Identity logs and data logs checked for coverage.
- [ ] Persistence path chosen for stealth, not only for privilege.
- [ ] Exfil channel matches business baseline.
- [ ] Tokens and credentials scoped and rotated.
- [ ] Cloud persistence and OAuth grants removed after the engagement.
