# Project: AI-Assisted, Multi-Cloud SOC

A solo portfolio project, the follow-on to `project-Sentinel-SOC`. One stolen lab
identity moves from Entra ID into Azure (Key Vault), into AWS through IAM Identity
Center federation, and onto an EC2 instance through SSM. Sentinel joins the steps into
one incident; the owner investigates from the incident, works out the blast radius, and
contains the identity in both clouds and the host. Per-identity KQL time-series anomaly
rules are the ML part. Azure Policy deploys the Azure Monitor Agent to the EC2 instance
through Azure Arc.
The owner reads every change as a diff in VS Code and commits it himself.

Status: scoping. Nothing is built yet.

## Hard rules (do not break, even if asked in passing)

1. **Never commit, push, stage, reset, clean or rebase.** Edit files only. The owner reviews the diff and commits. (Enforced by `.claude/settings.json` deny rules.)
2. **Never run `terraform apply`, `destroy`, `import` or `state`.** Apply runs only in GitHub Actions, after the owner approves the `production-demo` environment. Allowed locally: `terraform fmt`, `terraform init -backend=false`, `terraform validate`. Do not run `terraform plan`; the PR's CI job posts the plan, and the owner pastes it.
3. **No cloud changes.** Do not run `az login` or `aws configure`/`aws sso login`, and do not run any `az`/`aws` command that creates, updates or deletes anything. Read-only `show`/`list`/`describe` is fine only if the owner is already logged in.
4. **No secrets.** Do not read or write `terraform.tfvars`, `*.tfstate`, `.env`, keys or `*.parameters.local.json`. Terraform inputs come from GitHub secrets and variables, never from files. Never put a subscription ID, tenant ID, AWS account ID, key or real attacker IP in a file.
5. **Never invent results.** Metrics, detections, timestamps and screenshots come from real runs. Until then use `[placeholders]`.
6. **Attack scripts are for the owner to run.** The simulated attack uses lab accounts and lab resources only, goes into scripts, and is never run by you. No real users, real data or real external targets.
7. **Keep the baseline honest.** `project-Sentinel-SOC`'s workbook already measures time to acknowledge, time to contain and approval latency. Those numbers are the comparison point this project must improve on — do not restate them as this project's own results.

## Keep it simple

- **MVP first.** Build only the README's MVP phases until the end-to-end story has run; wave 2 comes after. Every feature must name the problem (P1–P4) or constraint it serves and the metric that shows it. If an idea passes neither, do not build it; mention it to the owner instead.
- The FinTech Global scenario is fictional. Its numbers are the story, never results.
- How the credentials were stolen is out of scope (that is `project-M365-BEC-IR-Lab`). No EU region, data residency, honeypots or MISP in the MVP; they were cut on purpose (see the README's Design notes).
- No Entra ID premium licence. The tenant runs on the Entra free tier (its P1/P2 trials are used up), so `SigninLogs`, Identity Protection and Graph activity logs are not available. Do not design anything that needs them; use Key Vault logs, `AzureActivity`, `AuditLogs` and CloudTrail instead.
- No variables, options or files "for later". If a value is not set by the owner, hard-code it.
- Everything is Terraform. Use an Azure Verified Module (AVM) where one exists, pinned to an exact version, with `enable_telemetry = false`; otherwise use the native `azurerm`/`azapi` or `aws` resource.
- Same CI/CD design as `project-Sentinel-SOC` and `project-IaC-Azconfig`: PR runs fmt, validate, Checkov and gitleaks with the read-only CI identity, then plan; merge to main applies with the CD identity after the owner approves `production-demo`.
- ML detection here means anomaly detection (KQL time-series functions in the MVP, UEBA in wave 2), which is different from having an AI draft KQL rules. An anomaly raises severity; it never decides an incident or a response.
- Check event names and join fields against real data from phase 1 before writing a rule. Do not guess CloudTrail or IAM Identity Center field names.
- AWS machines need Azure Arc before Azure Policy can install the AMA and associate a DCR (built-in policies, using the machine's system-assigned managed identity). Onboard to Arc first.

## Writing

- Repo files are in English, short and plain. The owner writes to you in Chinese; reply in Chinese.
- Defang IPs and URLs in any triage notes (`203[.]0[.]113[.]10`, `hxxp://`).
- Record notable design changes in the README's Design notes as the project goes.
