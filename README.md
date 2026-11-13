# project-AI-Multicloud-SOC

AI-assisted, multi-cloud SOC on Microsoft Sentinel. The follow-on to
[project-Sentinel-SOC](https://github.com/hanqin-lyu/project-Sentinel-SOC): that
project is the manual, rule-based baseline; this one adds ML-based anomaly detection,
threat hunting, and log collection across **Azure and AWS**.

Status: scoping. Nothing is built yet — this repo currently holds the shared scaffold
(CI/CD pipeline, Checkov/gitleaks config, ignore rules) carried over from the baseline.

## What changes from the first project

| Area | First project (baseline) | This project |
|---|---|---|
| Analysis | Static, rule-based KQL | ML / AI-assisted anomaly detection |
| Operating model | Manual SecOps | AI-assisted triage and response |
| Threat hunting | None | Added |
| Log collection | AMA + DCR on one Azure VM, static monitoring | Azure Policy deploys AMA automatically to Azure **and AWS** machines (AWS via Azure Arc) |
| Workspaces | One | Several, with queries across workspaces and across clouds |
| Detections | Hand-written KQL rules | ML-based anomaly detection, mapped to MITRE ATT&CK with coverage-gap analysis |

## Things to settle first

- **AWS needs Azure Arc.** Azure Policy only reaches AWS machines once they are onboarded
  to Azure Arc. Microsoft's built-in policies then install the Azure Monitor Agent and
  associate a data collection rule on the Arc-enabled servers, using each machine's
  system-assigned managed identity. Onboard to Arc first.
- **Define what the ML does.** Detection here means ML anomaly detection (for example
  UEBA and the KQL time-series anomaly functions), which is a different approach from
  having an AI draft KQL rules. Write the exact scope down before building.
- **Keep the baseline's numbers.** The first project's workbook already measures time to
  acknowledge, time to contain and approval latency. Those are the comparison point this
  project has to improve on.

## Stack

Microsoft Sentinel · Azure Policy · Azure Arc · Azure Monitor Agent · KQL · MITRE ATT&CK
· Terraform (AVM) · GitHub Actions (OIDC). AWS collection is onboarded through Azure Arc.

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

## Design notes

_(Record notable design decisions and changes here as the project is built.)_

## Out of scope

Carried over from the baseline's boundaries; this project is where they come back in.
Not in scope for the baseline, by design: AI/ML analysis, threat hunting, multi-workspace
and multi-cloud collection — which is the whole point of this project.
