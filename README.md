# project-AI-Multicloud-SOC

AI-assisted, multi-cloud SOC on Microsoft Sentinel, with MISP as the threat-intelligence
platform. The follow-on to
[project-Sentinel-SOC](https://github.com/hanqin-lyu/project-Sentinel-SOC): that
project is the manual, rule-based baseline; this one adds ML anomaly detection, threat
intelligence, automated containment across **Azure and AWS**, and EU data residency.

Status: scoping. Nothing is built yet — this repo currently holds the shared scaffold
(CI/CD pipeline, Checkov/gitleaks config, ignore rules) carried over from the baseline.

## Scenario

The lab plays a fictional company. Names and numbers in this section are the story,
not measured results.

- **FinTech Global**, headquartered in Melbourne, runs on Azure (Australia East) with
  Microsoft Sentinel as its SIEM.
- It has just acquired **EuroPay**, a European payment start-up whose services run on
  AWS (Frankfurt). They stay on AWS for now.
- **Data residency.** EuroPay's raw logs can hold customer personal data (GDPR). They
  stay in an EU workspace, `WS-AWS-EU`; personal data is removed before ingestion, and
  headquarters reaches EU data only through cross-workspace queries.
- **Identity.** Entra ID is federated with AWS IAM Identity Center so both teams can
  sign in to both clouds.

Three problems the project has to solve:

| # | Problem | What solves it here |
|---|---|---|
| P1 | Threat intelligence and detection are separate; each security team runs its own | MISP feeds indicators into both Sentinel workspaces; rules join them with anomalies |
| P2 | Free blocklists are full of stale indicators and cause constant false positives | MISP warninglists and decaying models, plus a behaviour check before an indicator counts |
| P3 | Blocking is a manual firewall change, and intelligence never flows back | Tiered automatic blocking in both clouds with expiry, and confirmed attackers written back to MISP |

## MVP: one end-to-end story

The MVP is done when this runs once, end to end, with evidence:

> An attacker hits the EU honeypot → the logs stay in `WS-AWS-EU`, account names
> hashed → an anomaly rule and a MISP match fire together → a High incident →
> the attacker IP is blocked in both clouds and unblocked when the block expires →
> the IP is written back to MISP, so the next attempt is recognised at once.

## Scope rules

- **Two questions for every feature:** which problem (P1–P3) or constraint does it
  serve, and which metric shows it worked? No answer, no build.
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
| Analysis | Static, rule-based KQL | ML anomaly detection (KQL time-series; UEBA in wave 2) |
| Threat intelligence | AbuseIPDB lookup per incident | MISP: feeds in, indicators to Sentinel, confirmed attackers back to MISP |
| Response | Manual playbook blocks in one NSG | Tiered automatic blocking in Azure and AWS, with expiry |
| Log collection | AMA + DCR on one Azure VM | Azure Policy deploys AMA and a per-region DCR to Azure **and AWS** machines (AWS via Azure Arc) |
| Data residency | One region | EU data stays in an EU workspace, personal data hashed at ingestion |
| Workspaces | One | Two, by region, with cross-workspace queries |
| Detections | Hand-written KQL rules | Anomaly + indicator scoring, mapped to MITRE ATT&CK |

## Scope of the ML

Written down before building, as the rules require.

**In scope (detection):**

- **KQL time-series anomalies (MVP).** Scheduled analytics rules that use
  `make-series` + `series_decompose_anomalies()` on volumes the baseline only counted
  with fixed thresholds: failed SSH logins per host, sudo per account, CloudTrail API
  calls per identity.
- **UEBA and Sentinel anomaly rules (wave 2).** Behaviour profiles for users, hosts and
  IPs (`BehaviorAnalytics`), and Microsoft's built-in ML anomaly templates (`Anomalies`),
  run in flighting mode first.
- **Anomalies are signals, not verdicts.** An anomaly raises an incident's score; the
  scoring rule decides the incident.

**In scope (AI-assisted, wave 2):** one Logic App writes a short incident summary as a
comment, using Azure OpenAI with the playbook's managed identity. It never closes,
blocks or changes severity.

**Out of scope:** an AI writing or deploying KQL rules, training custom models,
Security Copilot, any response decided by a model.

## How MISP works with the ML

MISP answers "is this known bad?"; the ML answers "is this unusual here?". Indicators
miss new attackers, and anomalies have no context, so the two are joined.

| Where | What happens | Tier |
|---|---|---|
| **Scoring** | One rule joins anomaly results with `ThreatIntelIndicators`. Anomaly + MISP match = High if the indicator has a recent sighting, otherwise Medium; anomaly only = Medium; match only = Low. | MVP |
| **Stale check** | A MISP match whose source shows normal behaviour (no anomaly in its time series) is marked "likely stale" in the incident. This cuts false positives from aged indicators (P2). | MVP |
| **Feedback** | When an incident is closed as a true positive, a playbook adds the attacker IP to a MISP event (tags `honeypot`, `tlp:amber`) and a sighting; a false positive adds a false-positive sighting, which MISP's decaying model uses (P3). | MVP |
| **AI summary** | The summary reads the matched MISP event (tags, galaxy clusters, ATT&CK techniques, first and last seen) and the anomaly details. The model explains; it does not decide. | Wave 2 |
| **Hunting** | Each hunt starts from an ATT&CK technique that MISP shows as active: "is technique X active here?" | Wave 2 |

## Containment

- **Tiers.** High incidents block automatically. Medium and Low use a manual playbook
  the analyst runs from the incident, as in the baseline. A wrong block on a payment
  service costs more than a slow one, so only the strongest signal acts alone.
- **Response order.** On a confirmed compromise the order is: scope it (source IP, the
  account used, what the attacker ran) -> isolate the host to stop lateral movement ->
  forensics and remediation; containment comes before deep investigation. The baseline
  only watches and keeps host containment manual, because its honeypot VM has no egress
  and a role-less identity, so there is no lateral path to cut. A production or payment
  host here does have that path, so host isolation is a first-class containment step,
  not an afterthought. It still follows the tier rule: isolate automatically only on the
  strongest signal, since wrongly isolating a payment service is as costly as wrongly
  blocking one.
- **Azure:** a deny rule in the honeypot's NSG, the same pattern as the baseline's
  `SOAR-Block-Attackers` rule.
- **AWS:** a deny entry in the honeypot subnet's network ACL. Security groups cannot
  deny, so the network ACL is the block point.
- **Expiry.** Each block is written with its expiry to `SOARBlocks_CL`, and a scheduled
  playbook removes expired blocks in both clouds, as in the baseline.
- **No AWS keys.** The AWS step runs with the playbook's managed identity: an AWS IAM
  role trusts Entra ID through OIDC, and the call uses `AssumeRoleWithWebIdentity`.

## Architecture

```text
 Australia East (HQ)                       Germany West Central / AWS Frankfurt (EU)
 ┌───────────────────────────┐             ┌──────────────────────────────────┐
 │ Azure VM honeypot         │             │ EC2 honeypot (eu-central-1)      │
 │  AMA ← Azure Policy       │             │  Arc agent, AMA ← Azure Policy   │
 │  DCR: HQ                  │             │  DCR: EU, hashes account names   │
 └────────────┬──────────────┘             └───────────────┬──────────────────┘
              ▼                                            ▼
 ┌───────────────────────────┐  workspace() ┌──────────────────────────────────┐
 │ WS-HQ-AU (Sentinel)       │◄─────────────│ WS-AWS-EU (Sentinel)             │
 │  rules, workbook,         │  queries,    │  Syslog, AWSCloudTrail,          │
 │  SOARBlocks_CL            │  no copies   │  AWSGuardDuty, EU rules          │
 └────▲───────────┬──────────┘              └───────▲──────────────▲───────────┘
      │ indicators│ incidents                       │ indicators   │ S3 → SQS
      │           ▼                                 │              │ (OIDC role)
 ┌────┴───────────────────┐   ┌─────────────────────┴───┐   CloudTrail, GuardDuty
 │ MISP VM (Docker)       │──►│ MISP2Sentinel push to   │
 │  feeds, warninglists,  │   │ both workspaces         │
 │  decaying models       │   └─────────────────────────┘
 └────▲───────────────────┘
      │ REST API: events, sightings
 ┌────┴───────────────────────────────────────────────┐
 │ Playbooks: block (NSG + AWS NACL), expire, feedback│
 └────────────────────────────────────────────────────┘
```

EU rules run in `WS-AWS-EU`, so EU logs are never copied out; only the incident reaches
headquarters. Indicators are not personal data about EuroPay's customers, so MISP pushes
them to both workspaces.

## Data sources

| Source | Path | Workspace | Table |
|---|---|---|---|
| Azure VM syslog + auditd | AMA, HQ DCR assigned by Azure Policy | `WS-HQ-AU` | `Syslog` |
| EC2 syslog + auditd | Arc → AMA, EU DCR assigned by Azure Policy (hashes account names) | `WS-AWS-EU` | `Syslog` |
| AWS control plane | CloudTrail → S3 → SQS, Sentinel AWS S3 connector | `WS-AWS-EU` | `AWSCloudTrail` |
| AWS threat findings | GuardDuty → S3, same connector | `WS-AWS-EU` | `AWSGuardDuty` |
| Threat intelligence | MISP → MISP2Sentinel → STIX upload API | both | `ThreatIntelIndicators` |
| Block log | Block and expire playbooks, Logs Ingestion API | `WS-HQ-AU` | `SOARBlocks_CL` |
| Entra sign-ins (wave 2) | Entra diagnostic setting | `WS-HQ-AU` | `SigninLogs` |
| Behaviour profiles (wave 2) | UEBA | both | `BehaviorAnalytics`, `Anomalies` |

The honeypots hold no customer data. Account names in SSH and sudo messages stand in
for personal data, so the EU DCR's transformation shows the mechanism.

## Phases

**MVP**

| Phase | Builds | Done when |
|---|---|---|
| 1. Collection and residency | Both workspaces, Azure Policy assignments per region (AMA + DCR), EC2 honeypot, Arc onboarding, AWS S3 connector, EU DCR transformation | Each source is in its workspace; a query shows no raw account name in `WS-AWS-EU`; nothing installed by hand |
| 2. MISP and scoring | MISP VM, feeds, warninglists, decaying models, MISP2Sentinel; time-series rules; scoring rule | A test indicator matches a test log row in each workspace; [N] days of history collected; a simulated attack is scored as in the table above |
| 3. Containment loop | Block playbooks (NSG + AWS NACL), expiry playbook, feedback playbook to MISP | The MVP story runs once end to end, with evidence |
| 4. Compare | Workbook panels for both projects | The metrics table is filled from real runs |

**Wave 2** (starts after phase 4)

| Phase | Builds | Done when |
|---|---|---|
| 5. UEBA and anomaly rules | UEBA in both workspaces, built-in anomaly rules in flighting, then promoted | Anomaly results are part of the scoring rule |
| 6. Cross-cloud identity chain | Entra ↔ IAM Identity Center federation; a rule that joins `SigninLogs` with `AWSCloudTrail` (`AssumeRoleWithSAML`, IAM changes) by user | A simulated risky sign-in followed by AWS privilege changes raises one incident |
| 7. AI triage | Summary playbook with Azure OpenAI and MISP context | A summary on every new incident; the analyst's actions are unchanged |
| 8. Hunting | Hunting queries (`azurerm_log_analytics_saved_search`), hunts seeded from MISP, write-ups in `docs/hunts/` with defanged indicators | [N] hunts with a hypothesis and a result |

## Metrics

All values come from real runs. Baseline values come from project-Sentinel-SOC's
workbook and are not this project's results.

| Metric | Baseline | This project | Shows |
|---|---|---|---|
| Time to acknowledge | [from baseline workbook] | [placeholder] | P3 |
| Time to contain | [from baseline workbook] | [placeholder] | P3 |
| Approval latency | [from baseline workbook] | [placeholder] | P3 |
| False positives per week | [placeholder] | [placeholder] | P2 |
| MISP matches marked likely stale | — | [placeholder] | P2 |
| Incidents with both anomaly and MISP match | — | [placeholder] | P1 |
| Blocks applied / expired automatically | — | [placeholder] | P3 |
| Indicators written back to MISP | — | [placeholder] | P3 |
| Raw account names found in `WS-AWS-EU` | — | [placeholder, target 0] | Residency |
| ATT&CK techniques covered | [placeholder] | [placeholder] | P1 |

## Stack

Microsoft Sentinel (Defender portal) · MISP (MISP2Sentinel, STIX upload API) · Azure
Policy · Azure Arc · Azure Monitor Agent (DCR transformations) · Logic Apps · Key Vault ·
KQL · MITRE ATT&CK · AWS EC2, network ACLs, CloudTrail, GuardDuty, S3, SQS, IAM ·
Terraform (AVM, `azurerm`, `azapi`, `aws`) · GitHub Actions (OIDC to Azure and AWS).
Wave 2 adds UEBA, Entra ID ↔ AWS IAM Identity Center and Azure OpenAI.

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

The MISP VM is Terraform like the honeypots; MISP runs from the official `misp-docker`
images, started by the first-boot script. Its admin password and API key are set by
hand and kept in Key Vault, never in the repo or the state.

## Decisions to settle

- **How EC2 joins Arc.** The Arc multicloud connector onboards EC2 without a secret in
  user data (it needs the SSM agent and an IAM role it creates). The other way is the
  Connected Machine agent with a service principal secret. Prefer the connector.
- **How MISP2Sentinel signs in.** The upload API (preview) needs an Entra token with
  Microsoft Sentinel Contributor on each workspace. Prefer the MISP VM's managed
  identity if MISP2Sentinel can use it; otherwise an app registration whose secret is
  in Key Vault.
- **How the playbook calls AWS.** Logic Apps cannot sign AWS API requests (SigV4)
  natively. Either a small Azure Function with `boto3` does the AWS step, or a Lambda
  in AWS is called with the web-identity credentials. Decide before phase 3.
- **Which MISP feeds.** A few free OSINT feeds that match the lab (SSH scanners and
  brute force IPs), to keep `ThreatIntelIndicators` small. List them here.
- **Lengths:** the history period in phase 2 and each phase's time box ([N]).

## Design notes

- **Fictional scenario, real lab.** The FinTech Global / EuroPay story sets the
  requirements; every number in the results comes from the lab.
- **MVP first, then wave 2.** The scope is cut to one end-to-end story (P1–P3 plus
  residency). Features with no build were removed rather than kept as paper design.
- **Workspaces by region.** EU machine and AWS logs go to `WS-AWS-EU`, Azure logs to
  `WS-HQ-AU`. Azure Policy assigns a different DCR per region's resource group.
- **Rules run where the data is.** EU rules run in `WS-AWS-EU`, so EU logs are not
  copied; MISP indicators are pushed to both workspaces instead of joining across
  regions.
- **Personal data removed at ingestion.** The EU DCR's `transformKql` hashes account
  names with `hash_sha256()`, so the raw value never reaches the workspace and rules
  can still group by the hash.
- **Two collection paths for AWS.** Machine logs go through Arc + AMA, so Azure Policy
  manages them like Azure VMs. Control-plane logs go through the AWS S3 connector,
  because CloudTrail and GuardDuty are not on a machine.
- **MISP through the STIX upload API.** MISP pushes to Sentinel (the older TIP
  connector is deprecated), so Sentinel needs no access to MISP. The feedback playbook
  does call the MISP API, so the MISP VM's NSG allows HTTPS from the Logic Apps service
  tag for the region and from the owner's IP only. AbuseIPDB from the baseline stays as
  a per-IP lookup.
- **Network ACL for AWS blocks.** Security groups only allow, so the deny goes in the
  honeypot subnet's network ACL.

## Out of scope

AI-written or AI-deployed detections, custom model training, Security Copilot, a third
cloud, Windows machines, sharing MISP data outside the lab, and any response a model
decides on its own.
