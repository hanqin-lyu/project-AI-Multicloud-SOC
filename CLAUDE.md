# Project: AI-Assisted, Multi-Cloud SOC

A solo portfolio project, the follow-on to `project-Sentinel-SOC`. That project is
the manual, rule-based baseline; this one adds ML-based anomaly detection, threat
hunting, and log collection across **Azure and AWS**. Azure Policy deploys the Azure
Monitor Agent to machines in both clouds (AWS machines via Azure Arc); detections move
from hand-written KQL to ML anomaly detection with MITRE ATT&CK coverage-gap analysis.
MISP is the threat-intelligence platform: it pushes indicators to Sentinel, its context
scores anomalies and feeds the AI incident summary, and closed incidents flow back to it.
The owner reads every change as a diff in VS Code and commits it himself.

Status: scoping. Nothing is built yet.

## Hard rules (do not break, even if asked in passing)

1. **Never commit, push, stage, reset, clean or rebase.** Edit files only. The owner reviews the diff and commits. (Enforced by `.claude/settings.json` deny rules.)
2. **Never run `terraform apply`, `destroy`, `import` or `state`.** Apply runs only in GitHub Actions, after the owner approves the `production-demo` environment. Allowed locally: `terraform fmt`, `terraform init -backend=false`, `terraform validate`. Do not run `terraform plan`; the PR's CI job posts the plan, and the owner pastes it.
3. **No cloud changes.** Do not run `az login` or `aws configure`/`aws sso login`, and do not run any `az`/`aws` command that creates, updates or deletes anything. Read-only `show`/`list`/`describe` is fine only if the owner is already logged in.
4. **No secrets.** Do not read or write `terraform.tfvars`, `*.tfstate`, `.env`, keys or `*.parameters.local.json`. Terraform inputs come from GitHub secrets and variables, never from files. Never put a subscription ID, tenant ID, AWS account ID, key or real attacker IP in a file.
5. **Never invent results.** Metrics, detections, timestamps and screenshots come from real runs. Until then use `[placeholders]`.
6. **Keep the baseline honest.** `project-Sentinel-SOC`'s workbook already measures time to acknowledge, time to contain and approval latency. Those numbers are the comparison point this project must improve on — do not restate them as this project's own results.

## Keep it simple

- **MVP first.** Build only the README's MVP phases until the end-to-end story has run; wave 2 comes after. Every feature must name the problem (P1–P3) or constraint it serves and the metric that shows it. If an idea passes neither, do not build it; mention it to the owner instead.
- The FinTech Global / EuroPay scenario is fictional. Its numbers are the story, never results.
- No variables, options or files "for later". If a value is not set by the owner, hard-code it.
- Everything is Terraform. Use an Azure Verified Module (AVM) where one exists, pinned to an exact version, with `enable_telemetry = false`; otherwise use the native `azurerm`/`azapi` or `aws` resource.
- Same CI/CD design as `project-Sentinel-SOC` and `project-IaC-Azconfig`: PR runs fmt, validate, Checkov and gitleaks with the read-only CI identity, then plan; merge to main applies with the CD identity after the owner approves `production-demo`.
- Define the scope of "what the ML does" in writing before building. ML detection here means anomaly detection (for example UEBA and the KQL time-series anomaly functions), which is different from having an AI draft KQL rules.
- AWS machines need Azure Arc before Azure Policy can install the AMA and associate a DCR (built-in policies, using the machine's system-assigned managed identity). Onboard to Arc first.

## Writing

- Repo files are in English, short and plain. The owner writes to you in Chinese; reply in Chinese.
- Defang IPs and URLs in any triage notes (`203[.]0[.]113[.]10`, `hxxp://`).
- Record notable design changes in the README's Design notes as the project goes.
