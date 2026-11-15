# project-AI-Multicloud-SOC

Investigating one stolen identity across Entra ID, Azure and AWS with Microsoft
Sentinel. The follow-on to
[project-Sentinel-SOC](https://github.com/hanqin-lyu/project-Sentinel-SOC): that
project detects and blocks an attacker at the network edge of one VM; this one follows
an attacker who already has valid credentials and moves from Entra ID into Azure, into
AWS through federation, and onto a machine. The work is correlating the pieces into one
incident, working out the blast radius, and containing it in both clouds.

Status: scoping. Nothing is built yet — this repo currently holds the shared scaffold
(CI/CD pipeline, Checkov/gitleaks config, ignore rules) carried over from the baseline.

## Scenario

The lab plays a fictional company. Names in this section are the story, not results.

- **FinTech Global**, headquartered in Melbourne, runs mostly on Azure (Australia East)
  with Microsoft Sentinel as its SIEM. One team's services run on AWS (Sydney).
- **Identity.** Staff sign in to both clouds with Entra ID, federated with AWS IAM
  Identity Center.
- **The incident.** One employee's credentials are stolen. How they were stolen is out
  of scope here (that is [project-M365-BEC-IR-Lab](https://github.com/hanqin-lyu/project-M365-BEC-IR-Lab));
  this project starts after the attacker has them.

Three problems the project has to solve:

| # | Problem | What solves it here |
|---|---|---|
| P1 | A cross-cloud attack is seen in pieces: Entra sign-ins, Azure activity, CloudTrail and host logs sit apart, so each alert looks small | One workspace, detections mapped to the same account entity, and a rule that joins the steps into one incident |
| P2 | Nobody can say quickly what a stolen identity can reach and what it actually touched | A blast-radius method: "could reach" from a read-only permission listing, "did touch" from the logs, side by side |
| P3 | Containment in one place leaves the other open: disabling the Entra user does not end an AWS session that was already issued | One ordered containment playbook across Entra ID, AWS and the host, with a check that the attacker's sessions stop working |

## MVP: one end-to-end story

The MVP is done when this runs once, end to end, with evidence:

> A test user's credentials are used from an unusual network → the attacker reads a
> secret from Azure Key Vault → federates into AWS through IAM Identity Center →
> lists IAM, reads an S3 bucket and creates an access key → uses SSM Session Manager
> to run commands on an EC2 instance → Sentinel raises **one** incident that holds every
> step → the investigation produces a timeline and a blast-radius table → containment
> runs across Entra ID, AWS and the host, and a re-test shows the attacker's sessions
> and key no longer work.

The attack runs only against lab accounts and resources, from a script the owner runs.

| Step | What happens | MITRE ATT&CK | Main tables |
|---|---|---|---|
| 1 | Sign-in with valid credentials from an unusual network | T1078.004 | `SigninLogs` |
| 2 | Read a secret from Key Vault | T1555.006 | `AzureDiagnostics` (Key Vault) |
| 3 | Federate into AWS; list IAM users and roles | T1078.004, T1087.004 | `SigninLogs`, `AWSCloudTrail` |
| 4 | Read an S3 bucket; create an access key | T1530, T1098.001 | `AWSCloudTrail` |
| 5 | SSM Session Manager to EC2; run commands | T1651 | `AWSCloudTrail`, `Syslog` |

Event names and fields are checked against real data in phase 1 before any rule is written.

## Scope rules

- **Two questions for every feature:** which problem (P1–P3) does it serve, and which
  metric shows it worked? No answer, no build.
- **Phase gates.** A phase starts only after the previous one's "done when" is shown
  with real evidence (query results, screenshots).
- **MVP first.** Wave 2 starts only after the MVP story has run.
- **New ideas wait.** They are not built until the MVP is done, and then only if they
  pass the two questions.
- **Time box and budget.** Each phase has a time box set by the owner ([N] weeks), and
  the subscription has a budget alert. Over budget means cutting a feature, not adding
  money.

## What changes from the first project

| Area | First project (baseline) | This project |
|---|---|---|
| Attacker | Unknown IPs brute-forcing a honeypot | A valid identity moving across Entra ID, Azure and AWS |
| Data | Syslog from one Azure VM | Entra sign-ins, Key Vault logs, CloudTrail, host logs from an AWS machine |
| Detection | Hand-written KQL per event | Per-step rules plus per-identity anomaly rules, joined into one incident |
| Investigation | Triage of single alerts | Cross-domain timeline and blast radius |
| Response | Block an IP in one NSG | Ordered containment of an identity in Entra ID and AWS, plus host isolation |
| Log collection | AMA + DCR on one Azure VM | Azure Policy deploys AMA to the AWS machine through Azure Arc |

## Detection

- **Per-step rules.** One scheduled rule per step in the table above, each mapped to the
  account entity (and IP and host where present), so Sentinel can group them.
- **Correlation rule.** Joins `SigninLogs`, Key Vault logs and `AWSCloudTrail` by user
  within a time window and raises one High incident when a sign-in is followed by
  activity in both clouds. Which field links an Entra user to its AWS session is
  confirmed in phase 1.
- **Anomaly rules (ML).** KQL time-series rules (`make-series` +
  `series_decompose_anomalies()`) per identity: CloudTrail API calls, distinct AWS
  services used, Key Vault secret reads. An anomaly raises an incident's severity; it
  does not decide the incident.

**Out of scope for the ML:** an AI writing or deploying KQL rules, training custom
models, Security Copilot, any response decided by a model.

## Blast radius

Answered for the stolen identity in two columns:

| | Could reach | Did touch |
|---|---|---|
| Source | Read-only permission listing at investigation time: Entra groups and roles, Azure role assignments, IAM Identity Center permission sets and accounts | Logs: every action by that identity in `SigninLogs`, Key Vault logs, `AWSCloudTrail`, `Syslog` |
| Output | Table in the walkthrough | Timeline in the walkthrough |

The gap between the columns is what the attacker did not use but could have, and it
drives the hardening recommendations.

## Containment

- **Order.** Scope it (account, sessions, resources touched) → contain the identity in
  both clouds → isolate the host → rotate what was exposed → investigate further.
  Containment comes before deep investigation.
- **Entra ID:** revoke sign-in sessions and disable the account.
- **AWS:** remove the user's IAM Identity Center access, revoke the role sessions already
  issued, and delete the access key the attacker created. The exact session-revocation
  method is confirmed against AWS documentation before phase 4.
- **Host:** move the EC2 instance to a security group with no rules (no inbound, no outbound).
- **Exposed secret:** rotate the Key Vault secret that was read.
- **Approval.** The playbook runs from the incident after the analyst approves, as in the
  baseline. Disabling a real user by mistake is costly, so no step runs on its own.
- **No AWS keys.** The AWS step runs with the playbook's managed identity: an AWS IAM
  role trusts Entra ID through OIDC, and the call uses `AssumeRoleWithWebIdentity`.

## Architecture

```text
 Entra ID (lab tenant) ──SAML──► AWS IAM Identity Center (Sydney)
   │ diagnostic setting               │ permission set
   │                                  ▼
   │                  AWS account: S3 bucket, IAM, EC2 (Arc agent, AMA)
   │                     │ CloudTrail → S3 → SQS        │ Syslog via AMA
   ▼                     ▼                              ▼
 ┌──────────────────────────────────────────────────────────────┐
 │ Log Analytics + Sentinel (Australia East), one workspace     │
 │  SigninLogs, AuditLogs, AzureDiagnostics (Key Vault),        │
 │  AWSCloudTrail, Syslog — rules, correlation, workbook        │
 └───────────────▲──────────────────────────────┬───────────────┘
                 │ Key Vault diagnostic setting │ incident
          Azure Key Vault (test secret)         ▼
                                  Containment playbook (Entra ID, AWS, host)
```

## Data sources

| Source | Path | Table |
|---|---|---|
| Entra sign-ins and audit | Entra diagnostic setting | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AuditLogs` |
| Key Vault access | Key Vault diagnostic setting | `AzureDiagnostics` |
| AWS control plane | CloudTrail → S3 → SQS, Sentinel AWS S3 connector | `AWSCloudTrail` |
| EC2 syslog + auditd | Arc → AMA, DCR assigned by Azure Policy | `Syslog` |
| Containment log | Playbook, Logs Ingestion API | `ContainmentActions_CL` |

## Phases

**MVP**

| Phase | Builds | Done when |
|---|---|---|
| 1. Identity and collection | Entra ↔ IAM Identity Center SSO for one test user, workspace, Entra and Key Vault diagnostic settings, CloudTrail + S3 connector, EC2 with Arc and Azure Policy (AMA + DCR) | One test session shows in all four sources, and one query joins them by user |
| 2. Detection and correlation | Per-step rules, correlation rule, anomaly rules, entity mapping | A run of the chain produces one incident that holds every step |
| 3. Investigation and blast radius | Hunting queries, read-only permission listing script, walkthrough with timeline and blast-radius table | The walkthrough is written from a real run, starting from the incident only |
| 4. Containment | Containment playbook across Entra ID, AWS and host; re-test script | After containment, the re-test shows every attacker session and the key rejected |
| 5. Compare | Workbook panels | The metrics table is filled from real runs |

**Wave 2** (starts after phase 5)

| Phase | Builds | Done when |
|---|---|---|
| 6. UEBA and anomaly templates | UEBA, built-in anomaly rules in flighting, then promoted | Their results are part of the correlation rule |
| 7. AI triage | Summary playbook with Azure OpenAI, reading the incident's entities and timeline | A summary on every new incident; the analyst's actions are unchanged |
| 8. Hunting | Saved hunting queries, write-ups in `docs/hunts/` | [N] hunts with a hypothesis and a result |

## Metrics

All values come from real runs. Baseline values come from project-Sentinel-SOC's
workbook and are not this project's results.

| Metric | Baseline | This project | Shows |
|---|---|---|---|
| Alerts from one chain run | — | [placeholder] | P1 |
| Incidents from one chain run | — | [placeholder, target 1] | P1 |
| Time to acknowledge | [from baseline workbook] | [placeholder] | P1 |
| Time from incident to blast-radius table | — | [placeholder] | P2 |
| Resources the identity could reach vs touched | — | [placeholder] | P2 |
| Time to contain | [from baseline workbook] | [placeholder] | P3 |
| AWS session still valid after Entra disable only | — | [placeholder] | P3 |
| Attacker actions that succeed after containment | — | [placeholder, target 0] | P3 |

## Stack

Microsoft Sentinel (Defender portal) · Entra ID · AWS IAM Identity Center · Azure Key
Vault · Azure Policy · Azure Arc · Azure Monitor Agent · Logic Apps · KQL · MITRE ATT&CK ·
AWS IAM, S3, EC2, SSM, CloudTrail, SQS · Terraform (AVM, `azurerm`, `azuread`, `azapi`,
`aws`) · GitHub Actions (OIDC to Azure and AWS). Wave 2 adds UEBA and Azure OpenAI.

## Deployment

Same CI/CD design as [project-Sentinel-SOC](https://github.com/hanqin-lyu/project-Sentinel-SOC)
and [project-IaC-Azconfig](https://github.com/hanqin-lyu/project-IaC-Azconfig): the same
subscription and OIDC identities.

| Event | Identity | Steps |
|---|---|---|
| Pull request | CI (read-only) | `fmt -check`, `validate`, Checkov (SARIF to the Security tab), gitleaks, `plan` (shown in the job summary) |
| Push to `main` | CD (read-write) | A deployment request for the `production-demo` environment; after the owner approves it, `apply` |

State is in an Azure storage account. Terraform inputs come from GitHub variables and
secrets, never from files.

AWS uses the same pattern: two IAM roles trusted through GitHub's OIDC provider, a
read-only one for pull requests and a write one that only the `production-demo`
environment can assume. No AWS access keys are stored.

## Decisions to settle

- **Licence.** Sending sign-in logs to Sentinel needs an Entra ID P1 or P2 licence in
  the tenant (one is enough); audit logs work on Free. P2 adds Identity Protection risk
  detections. Decide which, and whether a trial covers the build window.
- **SSO setup.** Which parts of the Entra ↔ IAM Identity Center SAML setup Terraform
  can own, and which are done by hand and written down in `docs/setup.md`. Users are
  created by hand for one test user; SCIM provisioning only if needed.
- **How EC2 joins Arc.** The Arc multicloud connector onboards EC2 without a secret in
  user data (it needs the SSM agent and an IAM role it creates). The other way is the
  Connected Machine agent with a service principal secret. Prefer the connector.
- **How the playbook calls AWS.** Logic Apps cannot sign AWS API requests (SigV4)
  natively. Either a small Azure Function with `boto3` does the AWS step, or a Lambda in
  AWS is called with the web-identity credentials. Decide before phase 4.
- **Lengths:** each phase's time box ([N]).

## Design notes

- **Fictional scenario, real lab.** The FinTech Global story sets the requirements;
  every number in the results comes from the lab.
- **Re-scoped from the first draft (Nov 2026).** The first draft was an EU honeypot with
  GDPR data residency, two regional workspaces, MISP threat intelligence and automatic
  IP blocking in both clouds. It mostly repeated the baseline at a larger size and showed
  automation, not investigation. The cross-cloud identity chain, which was wave 2 phase 6,
  became the MVP. Removed: the EU region and residency, the second workspace, the
  honeypots, MISP and automatic IP blocking. MISP can come back in wave 2 only if it
  passes the two questions.
- **Starts after the credentials are stolen.** How the account was compromised is
  covered by project-M365-BEC-IR-Lab, so the two projects do not overlap.
- **One workspace.** All sources land in one workspace, so the correlation rule needs no
  cross-workspace queries.
- **Two collection paths for AWS.** Machine logs go through Arc + AMA, so Azure Policy
  manages them like Azure VMs. Control-plane logs go through the AWS S3 connector,
  because CloudTrail is not on a machine.
- **Host isolation by security group.** Security groups only allow, so isolating means
  moving the instance to a group with no rules.

## Out of scope

AI-written or AI-deployed detections, custom model training, Security Copilot, a third
cloud, on-premises Active Directory, Windows machines, real users or real data, and any
response a model decides on its own.
