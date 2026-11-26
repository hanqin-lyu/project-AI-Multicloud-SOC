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

Four problems the project has to solve:

| # | Problem | What solves it here |
|---|---|---|
| P1 | A cross-cloud attack is seen in pieces: Azure activity, Key Vault, CloudTrail and host logs sit apart, so each alert looks small | One workspace, detections mapped to the same account and IP entities, and a rule that joins the steps into one incident |
| P2 | Nobody can say quickly what a stolen identity can reach and what it actually touched | A blast-radius method: "could reach" from a read-only permission listing, "did touch" from the logs, side by side |
| P3 | Containment in one place leaves the other open: disabling the Entra user does not end an AWS session that was already issued | One ordered containment playbook across Entra ID, AWS and the host, with a check that the attacker's sessions stop working |
| P4 | Not every alert is real: a false positive, acted on by over-aggressive automation, disables a real identity and causes an outage | Anomaly rules only raise severity; the cross-cloud containment is gated behind a human approval in Slack, and a false-positive run shows the gate holds and nothing is contained |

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
| 1 | Sign-in with valid credentials from an unusual network | T1078.004 | Not ingested (see below); evidence from the Entra admin center |
| 2 | Read a secret from Key Vault | T1555.006 | `AZKVAuditLogs`, `AzureActivity` |
| 3 | Federate into AWS; list IAM users and roles | T1078.004, T1087.004 | `AWSCloudTrail` (IAM Identity Center sign-in events, IAM calls) |
| 4 | Read an S3 bucket; create an access key | T1530, T1098.001 | `AWSCloudTrail` |
| 5 | SSM Session Manager to EC2; run commands | T1651 | `AWSCloudTrail`, `Syslog` |

**No Entra sign-in logs in Sentinel.** Sending `SigninLogs` to Sentinel needs an Entra ID
P1 or P2 licence, and this tenant's free trials are used up. The lab runs with no Entra
premium licence: the attacker's IP and identity are first seen in Sentinel at step 2
(Key Vault logs carry the caller's UPN and IP) and again at step 3 (CloudTrail records
the IAM Identity Center sign-in with its source IP). Step 1 is still investigated: the
test user's sign-ins are read in the Entra admin center (7-day retention on the free
tier) and screenshots go into the walkthrough.

Event names and fields are checked against real data in phase 1 before any rule is written.

## Scope rules

- **Two questions for every feature:** which problem (P1–P4) does it serve, and which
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
| Data | Syslog from one Azure VM | Azure activity, Key Vault logs, CloudTrail, host logs from an AWS machine |
| Detection | Hand-written KQL per event | Per-step rules plus per-identity anomaly rules, joined into one incident |
| Investigation | Triage of single alerts | Cross-domain timeline and blast radius |
| Response | Auto-block an IP in one NSG | Ordered containment of an identity in Entra ID and AWS, plus host isolation, gated behind a human approval in Slack |
| Log collection | AMA + DCR on one Azure VM | Azure Policy deploys AMA to the AWS machine through Azure Arc |

## Detection

- **Per-step rules.** One scheduled rule per step in the table above, each mapped to the
  account entity (and IP and host where present), so Sentinel can group them.
- **Correlation rule.** Joins Key Vault logs, `AzureActivity` and `AWSCloudTrail` by user
  and source IP within a time window, and raises one High incident when the same
  identity acts in both clouds from an IP it has not used before. Which field links an
  Entra user to its AWS session is confirmed in phase 1: since July 2025 IAM Identity
  Center sign-in events no longer carry the user name, so the link is expected to come
  from the role session name on `AWSReservedSSO_*` sessions or an Identity Store user ID
  lookup.
- **New IP for an identity.** With no sign-in logs, "unusual network" is detected from
  the first action instead: the first time an identity's Key Vault, Azure or CloudTrail
  activity comes from an IP not seen for it in the last [N] days.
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
| Source | Read-only permission listing at investigation time: Entra groups and roles, Azure role assignments, IAM Identity Center permission sets and accounts | Logs: every action by that identity in Key Vault logs, `AzureActivity`, `AWSCloudTrail`, `Syslog`, plus the Entra admin center sign-in view |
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
- **Approval gate (Slack).** On a new incident the playbook posts a summary to Slack and
  waits; it runs the containment steps only after the analyst approves there, and runs
  nothing if the analyst rejects. Disabling a real user by mistake is costly, so no step
  runs on its own. The baseline auto-blocks an attacker IP with no human; identity
  containment has a far larger blast radius, so it is deliberately gated. (The AI-drafted
  recommendation inside that Slack message is wave 2, phase 7; the MVP proves the gate
  with a human first.)
- **No AWS keys.** The AWS step runs with the playbook's managed identity: an AWS IAM
  role trusts Entra ID through OIDC, and the call uses `AssumeRoleWithWebIdentity`.

## False-positive run

To show the gate matters, the lab also runs one benign-but-unusual action with the test
identity — a real action, not a synthetic log: for example Key Vault and AWS work from a second
legitimate network, or a legitimate burst of Key Vault secret reads during a mock
"deployment". The per-identity anomaly rule fires and raises severity, exactly as it
would for the attack.

What follows is the point: the analyst triages it, sees it is benign, and **rejects** it
at the Slack approval gate, so no containment runs — no real user is disabled. The
walkthrough records why it was dismissed, and one tuning iteration follows (raise the
threshold, scope out the known service account or maintenance window, or require a second
signal before the incident is raised). This is the P4 story, and it reuses the same
anomaly rules and the same gate the attack path uses.

```text
 Entra ID (free tier) ──SAML──► AWS IAM Identity Center (Sydney)
   │ AuditLogs only                   │ permission set
   │ (no SigninLogs)                  ▼
   │                  AWS account: S3 bucket, IAM, EC2 (Arc agent, AMA)
   │                     │ CloudTrail → S3 → SQS        │ Syslog via AMA
   ▼                     ▼                              ▼
 ┌──────────────────────────────────────────────────────────────┐
 │ Log Analytics + Sentinel (Australia East), one workspace     │
 │  AuditLogs, AzureActivity, AZKVAuditLogs (Key Vault),        │
 │  AWSCloudTrail, Syslog — rules, correlation, workbook        │
 └───────────────▲──────────────────────────────┬───────────────┘
                 │ Key Vault diagnostic setting │ incident
          Azure Key Vault (test secret)         ▼
                                  Containment playbook (Entra ID, AWS, host)
```

## Data sources

| Source | Path | Table |
|---|---|---|
| Entra audit (user disabled, sessions revoked) | Entra diagnostic setting; works on the free tier | `AuditLogs` |
| Azure control plane | Azure Activity connector; free in Sentinel | `AzureActivity` |
| Key Vault access | Key Vault diagnostic setting, resource-specific mode | `AZKVAuditLogs` |
| AWS control plane | CloudTrail → S3 → SQS, Sentinel AWS S3 connector | `AWSCloudTrail` |
| EC2 syslog + auditd | Arc → AMA, DCR assigned by Azure Policy | `Syslog` |
| Containment log | Playbook, Logs Ingestion API | `ContainmentActions_CL` |

## Phases

**MVP**

| Phase | Builds | Done when |
|---|---|---|
| 1. Identity and collection | Entra ↔ IAM Identity Center SSO for one test user, workspace, Entra (audit only), Azure Activity and Key Vault diagnostic settings, CloudTrail + S3 connector, EC2 with Arc and Azure Policy (AMA + DCR) | One test session shows in Key Vault logs, `AzureActivity`, `AWSCloudTrail` and `Syslog`, and one query joins them by user |
| 2. Detection and correlation | Per-step rules, correlation rule, anomaly rules, entity mapping | A run of the chain produces one incident that holds every step |
| 3. Investigation and blast radius | Hunting queries, read-only permission listing script, walkthrough with timeline and blast-radius table | The walkthrough is written from a real run, starting from the incident only |
| 4. Containment | Containment playbook across Entra ID, AWS and host; Slack approval gate; re-test script; one benign false-positive run | After approval, the re-test shows every attacker session and the key rejected; the false-positive run is rejected at the gate and contains nothing |
| 5. Compare | Workbook panels | The metrics table is filled from real runs |

**Wave 2** (starts after phase 5)

| Phase | Builds | Done when |
|---|---|---|
| 6. UEBA and anomaly templates | UEBA, built-in anomaly rules in flighting, then promoted | Their results are part of the correlation rule |
| 7. AI triage | Summary playbook with Azure OpenAI, reading the incident's entities and timeline; the summary and a proposed action ride inside the Slack approval message | A summary on every new incident; the analyst still approves or rejects; approval latency is measured against the baseline |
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
| False positive rejected at the approval gate | — | [placeholder, target 1] | P4 |
| Containment actions taken on the false positive | — | [placeholder, target 0] | P4 |
| Approval latency | [from baseline workbook] | [placeholder] | P4 |

## Stack

Microsoft Sentinel (Defender portal) · Entra ID · AWS IAM Identity Center · Azure Key
Vault · Azure Policy · Azure Arc · Azure Monitor Agent · Logic Apps · Slack (approval
gate) · KQL · MITRE ATT&CK · AWS IAM, S3, EC2, SSM, CloudTrail, SQS · Terraform (AVM,
`azurerm`, `azuread`, `azapi`, `aws`) · GitHub Actions (OIDC to Azure and AWS). Wave 2
adds UEBA and Azure OpenAI.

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

- **Entra user ↔ AWS session link.** Which CloudTrail field identifies the test user
  (role session name on `AWSReservedSSO_*` sessions, or Identity Store user ID), checked
  on real events in phase 1.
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
- **No Entra ID premium licence (Nov 2026).** The tenant's free P1, P2 and ID Governance
  trials were used by the identity governance project, so the lab runs on the Entra free
  tier. `SigninLogs`, Identity Protection, provisioning logs and Microsoft Graph activity
  logs are not available. The stolen identity only transits Entra here; the pivot
  evidence is in Key Vault data-plane logs (`AZKVAuditLogs`, which carry the caller's UPN
  and IP), `AzureActivity` (free in Sentinel) and CloudTrail (which records the IAM
  Identity Center sign-in with its source IP). Sign-in-level investigation of Entra is
  covered by project-M365-BEC-IR-Lab, whose E5 trial tenant includes P2. Buying one P1
  licence for the build window was the alternative; it was not needed for the story.
- **One workspace.** All sources land in one workspace, so the correlation rule needs no
  cross-workspace queries.
- **Two collection paths for AWS.** Machine logs go through Arc + AMA, so Azure Policy
  manages them like Azure VMs. Control-plane logs go through the AWS S3 connector,
  because CloudTrail is not on a machine.
- **Host isolation by security group.** Security groups only allow, so isolating means
  moving the instance to a group with no rules.
- **The gate before the assist.** False positives are normal, and an over-aggressive
  automation rule turns one into an outage. The baseline auto-blocks an attacker IP with
  no human; identity containment here is higher-stakes, so it is gated behind a human
  approval in Slack, and a benign false-positive run proves the gate holds. Only in
  wave 2 does the AI draft the recommendation inside that Slack message to speed the
  decision — it drafts and proposes, never approves or executes. The MVP proves the gate
  with a human first, so the AI is added to a control that already works, not relied on
  to be the control.

## Out of scope

AI-written or AI-deployed detections, custom model training, Security Copilot, a third
cloud, on-premises Active Directory, Windows machines, Entra ID premium licences, real
users or real data, and any response a model decides on its own.
