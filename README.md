<div align="center">

<img src="public/favicon.svg" alt="CloudPilot AI" width="76" height="76" />

# CloudPilot AI

**Event-driven AWS cloud security operations agent for real-time auditing, investigation, and guarded remediation.**

[![Live Demo](https://img.shields.io/badge/Live_Demo-CloudPilot_AI-2563eb?style=for-the-badge)](https://cloudpilot-ai.codeworker.workers.dev/)
[![Frontend](https://img.shields.io/badge/React_18-TypeScript_%2B_Vite-0ea5e9?style=for-the-badge)](package.json)
[![Backend](https://img.shields.io/badge/Deno-Supabase_Edge_%2F_SQLite-059669?style=for-the-badge)](local-server.ts)
[![AWS SDK v3](https://img.shields.io/badge/AWS_SDK_v3-40%2B_Services-d97706?style=for-the-badge)](supabase/functions/aws-executor/index.ts)

[Live Demo](https://cloudpilot-ai.codeworker.workers.dev/) • [Technical Documentation](TECHNICAL_DOCUMENTATION.md) • [Security Manual](SECURITY.md) • [Quick Start](#quick-start)

</div>

---

CloudPilot AI pairs a conversational orchestration engine (**Claude Sonnet 5** & **Claude Opus 5**) with an **In-VPC EventBridge + Lambda sidecar** to detect and remediate security misconfigurations across IAM, S3, EC2, VPC, and CloudTrail. Every finding and action executes through **live, authenticated AWS SDK v3 API calls** using server-side cross-account `sts:AssumeRole` credentials — never simulated — and is pre-screened by deterministic command policies and an independent **Safety Gate Judge** before execution.

---

## Table of Contents

- [Key Capabilities](#key-capabilities)
- [System Architecture](#system-architecture)
- [Intent Routing, Dynamic Skills & Safety Gate](#intent-routing-dynamic-skills--safety-gate)
- [In-VPC Mini Agent (`/in-vpc-agent`)](#in-vpc-mini-agent-in-vpc-agent)
- [Quick Start](#quick-start)
- [AWS Setup & IAM Permissions](#aws-setup--iam-permissions)
- [Using CloudPilot AI](#using-cloudpilot-ai)
- [Tech Stack & API Limits](#tech-stack--api-limits)

---

## Key Capabilities

| Pillar | What CloudPilot AI Delivers |
| :--- | :--- |
| **Live AWS Auditing & Compliance** | Executes real AWS SDK v3 API calls across 40+ AWS service clients with **Zero Simulation Tolerance**; tracks compliance across **CIS AWS Foundations**, **NIST 800-53**, **PCI-DSS**, **ISO 27001**, **SOC 2**, and **HIPAA**. |
| **Smart Intent & Skills Engine** | Single-shot intent classification narrows the active tool surface and activates one of **9 specialist personas** plus a general fallback (or custom personas in `/skills`) before the ReAct loop starts. |
| **Zero-Trust Safety Gate** | Server-side `sts:AssumeRole` with per-customer `ExternalId`, pre-flight IAM checks, read-only-by-default command policy (`aws-command-policy.ts`), destructive/defense-evasion/PrivEsc blocklists, server-side UI approvals (`pending_aws_actions`), and an independent **LLM Safety Gate Judge**. |
| **In-VPC Mini Agent (`/in-vpc-agent`)** | Serverless EventBridge + Lambda sidecar (`deploy/`) that evaluates CloudTrail mutation events inside your private VPC perimeter and streams real-time telemetry over TLS. |
| **Operations & Scheduled Automation** | Centralized `/operations` control plane for event policies, drift baselines, cost anomaly rules, runbooks, and `pg_cron` automation (`guardian-scheduler`). |
| **Governance, Reports & Alerts** | Streams findings with copy-ready AWS CLI fixes, Account Health Scores, PDF exports, **S3 Object Lock (WORM)** archival, CloudWatch logging, and AWS SNS / Slack / PagerDuty notifications. |

---

## System Architecture

<div align="center">
  <img src="docs/images/architecture-overview.png" alt="CloudPilot AI End-to-End System Architecture" width="100%" />
  <br />
  <em>Figure 1: End-to-end request flow across the React console, server-side STS credential exchange, AI orchestration, Safety Gate, AWS SDK v3 execution, and audit logging.</em>
</div>

### How a Request Flows End to End

1. **Client & Server-Side STS Auth (`aws-exchange-credentials`)** — Requests enter from the React console (`/app`). Customers onboard via cross-account IAM Role ARN + a server-generated per-customer `ExternalId` (`cloudformation/cloudpilot-readonly-role.yaml`). `aws-agent` resolves credentials server-side via `sts:AssumeRole` (`DurationSeconds: 3600`, 1-hour session), never sending temporary session keys to the browser, alongside an automatic **Pre-Flight IAM Boundary Check**. Legacy browser-supplied IAM access keys are disabled by default (`ENABLE_LEGACY_ACCESS_KEYS="false"`).
2. **Intent Classification & Skills Injection (`aws-agent`)** — The Intent Classifier maps the query to a domain and activates the matching specialist Skill (injecting domain directives and filtering the callable tool allowlist). The orchestrator runs a ReAct loop (up to 15 iterations) in either **Fast Scan** (Claude Sonnet 5) or **Deep Audit** (Claude Opus 5) mode.
3. **Safety Gate & Domain Routing (`aws-agent-tools` -> `aws-executor`)** — Before any AWS call runs, `aws-command-policy.ts` and the **Safety Gate Judge** inspect the proposed action (blocking destructive, defense-evasion, and privilege-escalation operations outright, and gating remaining writes behind stored UI approvals). Approved calls are routed via `aws-agent-tools` to `aws-agent-scanner` (audits, CIS, FinOps, drift, queries) or `aws-agent-ops` (runbooks, IAM/SG fixes, Organizations, incident response, attack simulation), then executed through `aws-executor` using per-request **AWS SDK for JS v3** clients (optionally over **AWS PrivateLink / VPC Endpoints** with Private DNS).
4. **Immutable Audit, Alerts & Dual-Mode State** — Tool executions log to **CloudWatch Logs** (`/cloudpilot/agent-audit`) and an **S3 Object Lock (WORM)** archive (`cloudpilot-audit-worm-*`), while alerts and report summaries dispatch via **AWS SNS / SES**, **Slack**, **PagerDuty**, and webhooks (`webhook-notify`).

### Dual-Mode Runtime & Database

CloudPilot AI uses the `@supabase/supabase-js` client across both cloud production and zero-dependency local development:

| Environment | Auth & Compute | Database & Persistence | Scheduled Automation |
| :--- | :--- | :--- | :--- |
| **Cloud (Production)** | Supabase GoTrue Auth (JWTs, MFA, SSO/SAML) + Supabase Edge Functions (Deno; `verify_jwt = true` on user endpoints, `x-guardian-secret` on internal cron/event endpoints, `STRIPE_WEBHOOK_SECRET` on billing webhooks) | **Supabase PostgreSQL** with Row-Level Security (RLS) policies | Native **`pg_cron`** + **`pg_net`** invokes `guardian-scheduler` (`x-guardian-secret` constant-time auth) for automated cost, drift, and SNS checks |
| **Local / Docker** | Local Deno gateway (`local-server.ts` on port `54321`) emulating Supabase Auth & PostgREST | Local **SQLite** database (`cloudpilot.db`) with PBKDF2 password hashing | Runs all edge function logic locally with zero external cloud DB setup |

> For the complete service-by-service breakdown and sequence internals, see [TECHNICAL_DOCUMENTATION.md](TECHNICAL_DOCUMENTATION.md).

---

## Intent Routing, Dynamic Skills & Safety Gate

<div align="center">
  <img src="docs/images/intent-skills-safety-pipeline.png" alt="Smart Intent Routing, Dynamic Skills, and Zero-Trust Safety Gate Pipeline" width="100%" />
  <br />
  <em>Figure 2: Dual scan-mode routing, dynamic specialist persona injection, tool allowlist scoping, and the 5-stage Safety Gate pipeline.</em>
</div>

### Dual Scan Engines

| Mode | Model | Execution Style | Best For |
| :--- | :--- | :--- | :--- |
| **Fast Scan** | Claude Sonnet 5 (`ANTHROPIC_MODEL`) | Single-pass | Quick audits, S3/SG checks, resource listings, everyday security Q&A |
| **Deep Audit** | Claude Opus 5 (`ANTHROPIC_DEEP_MODEL`) | Multi-pass extended reasoning | CIS Benchmark evaluations, IAM privilege-escalation paths, cross-account trust & CloudTrail correlation |

### Intent Classifier & Specialist Skills (`aws-agent`)

Each classified intent activates a specialist persona badge in the chat UI and restricts the active tools to that domain (`AGENT_SKILLS` + `INTENT_TOOL_MAP` in `supabase/functions/aws-agent/index.ts`):

| Intent | Activated Skill | Scoped Tools | Example Query |
| :--- | :--- | :--- | :--- |
| `security_audit` | Security Audit Specialist | 2 tools | *"Audit my S3 buckets for public access"* |
| `cost_analysis` | FinOps Cost Analyst | 3 tools | *"Where am I wasting money?"* |
| `drift_detection` | Drift Detection Engineer | 3 tools | *"Show overnight drift"* |
| `org_management` | AWS Organizations Expert | 3 tools | *"Which accounts lack MFA?"* |
| `ops_automation` | Incident Response Operator | 4 tools | *"Run incident response playbook"* |
| `attack_simulation` | Red Team Simulation Expert | 4 tools | *"Simulate privilege escalation"* |
| `event_automation` | Event Automation Specialist | 3 tools | *"If anyone opens port 22, close it"* |
| `monitoring` | CloudWatch Monitoring Specialist | 2 tools | *"Check CloudWatch alarms for CIS 4.x"* |
| `direct_query` | Direct Query Agent | 1 tool | *"List my EC2 instances in us-east-1"* |
| `general` | General Cloud Security Assistant | All tools | Multi-domain or ambiguous queries |

You can also open **`/skills`** (**Skills Catalog & Persona Studio**) to inspect raw system directives for built-in personas, install presets (*Kubernetes & EKS Hardener*, *HIPAA Compliance Guard*, *Serverless FinOps*), or author custom keyword-triggered skills with scoped AWS tool access.

### Zero-Trust Safety & Security Controls

- **Server-Side STS + ExternalId:** Customer credentials are minted via `sts:AssumeRole` with a per-customer `ExternalId` (`stored_aws_credentials`, encrypted via `CREDENTIAL_VAULT_KEY`) and never returned to the browser.
- **Read-Only by Default & Multi-Stage Safety Gate:** Every tool call is validated for input bounds, checked against the 40+ AWS service map, screened against `DESTRUCTIVE_OPERATIONS` (`closeAccount`, `terminateInstances`, `deleteBucket`, etc.), `DEFENSE_EVASION_OPS` (`stopLogging`, `deleteTrail`, `deleteDetector`, `disableSecurityHub`, etc.), and `PRIVILEGE_ESCALATION_OPS`, gated by server-side UI approvals (`pending_aws_actions`) for writes, and reviewed in real time by the **Safety Gate Judge**.
- **Private Network & Immutable Trail:** Supports **AWS PrivateLink / VPC Endpoints** (Private DNS) and streams execution payloads to **CloudWatch Logs** + **S3 Object Lock (WORM)**. See [SECURITY.md](SECURITY.md) for the full threat model.

---

## In-VPC Mini Agent (`/in-vpc-agent`)

<div align="center">
  <img src="docs/images/in-vpc-mini-agent.png" alt="CloudPilot In-VPC Mini Agent Architecture" width="100%" />
  <br />
  <em>Figure 3: Serverless EventBridge + Lambda sidecar running inside your AWS VPC boundary with real-time TLS telemetry sync.</em>
</div>

For teams requiring event evaluation **100% inside their own AWS VPC boundary**, CloudPilot provides a serverless sidecar (`deploy/lambda/handler.ts`) triggered by **Amazon EventBridge** on CloudTrail mutations (`AuthorizeSecurityGroupIngress`, `PutBucketPolicy`, `PutBucketAcl`, `AttachUserPolicy`):

- **1-Click CloudFormation:** [`deploy/cloudformation/cloudpilot-in-vpc.yaml`](deploy/cloudformation/cloudpilot-in-vpc.yaml) — deploys Lambda + EventBridge rule + IAM Execution Role in under 60 seconds with **$0 idle cost**. Flags open `0.0.0.0/0` rules on ports 22/3389 and public S3 policy/ACL changes in real time *(auto-remediation IAM permissions are provisioned/scaffolded, not yet active)*.
- **Drop-In Terraform Module:** [`deploy/terraform/`](deploy/terraform/) — configurable inputs (`vpc_id`, `subnet_ids`, `cloudpilot_api_key`, `auto_remediation_enabled`) with DLQ and CloudWatch Logs retention.
- **Interactive Configurator & Cleanup (`/in-vpc-agent`):** Live parameter updates for CloudFormation/Terraform snippets, local drift testing, and 1-click CLI teardown streaming.

| Capability | AWS GuardDuty | AWS Security Hub | CloudPilot In-VPC Agent |
| :--- | :--- | :--- | :--- |
| **Response Latency** | 5-30+ minutes (batch logs) | Hourly / Daily scans | **Real time** (EventBridge -> Lambda) |
| **Action Taken** | Alert only | Alert only (compliance score) | **Real-Time Flagging** (open port 22/3389 & S3 exposure; auto-remediation scaffolded) |
| **Data Perimeter** | AWS global SaaS plane | AWS global SaaS plane | **100% inside your private VPC** |
| **Idle Cost** | VPC Flow Logs & CloudTrail GB billing | Per-check billing | **$0 idle / Serverless** |

---

## Quick Start

### Prerequisites

- An [Anthropic API Key](https://console.anthropic.com/)
- **Docker:** [Docker](https://docs.docker.com/get-docker/) + [Docker Compose](https://docs.docker.com/compose/install/) *(Recommended)*, **or Native:** [Node.js](https://nodejs.org/) v18+ / [Bun](https://bun.sh/)

### Option A: Docker (Recommended)

```sh
git clone https://github.com/ritvikindupuri/CloudPilot-AI---AWS-Security-Agent.git
cd CloudPilot-AI---AWS-Security-Agent

cp .env.example .env
# Edit .env and set ANTHROPIC_API_KEY and CREDENTIAL_VAULT_KEY (>= 32 chars)

docker compose up --build
```

Open **http://localhost:8080** in your browser (`8080` = Vite React frontend, `54321` = Deno gateway + `cloudpilot.db` SQLite).

<details>
<summary><b>Useful Docker Commands</b></summary>

```sh
docker compose up -d --build   # Run detached in background
docker compose logs -f         # Stream live logs
docker compose down            # Stop containers
docker compose down -v         # Stop and wipe local SQLite volume
```

</details>

### Option B: Native (Node.js / Deno)

```sh
git clone https://github.com/ritvikindupuri/CloudPilot-AI---AWS-Security-Agent.git
cd CloudPilot-AI---AWS-Security-Agent

npm install   # or: bun install
cp .env.example .env
```

Configure `.env` (see `.env.example` for all supported variables):

```env
ANTHROPIC_API_KEY="your-anthropic-api-key-here"
CREDENTIAL_VAULT_KEY="replace-with-a-long-random-vault-key"
ALLOWED_ORIGINS="http://localhost:8080,http://localhost:5173"

# Optional model overrides (aws-agent defaults to claude-sonnet-5 / claude-opus-5)
ANTHROPIC_MODEL="claude-sonnet-4-6"
ANTHROPIC_DEEP_MODEL="claude-opus-5"

# Cross-account AssumeRole platform credentials (optional for local dev)
# CLOUDPILOT_AWS_ACCESS_KEY_ID=""
# CLOUDPILOT_AWS_SECRET_ACCESS_KEY=""
# CLOUDPILOT_AWS_ACCOUNT_ID=""
ENABLE_LEGACY_ACCESS_KEYS="false"
```

Start both the Vite frontend (`http://localhost:8080`) and the local Deno server (`http://localhost:54321`):

```sh
npm run dev   # or: bun run dev
```

### Option C: 1-Click AWS Evaluation Sandbox & Automated Test Suite

Evaluate all built-in Quick Actions against safe, pre-populated AWS test resources without touching production:

```sh
# 1. Deploy free-tier evaluation stack (us-east-1)
aws cloudformation create-stack \
  --stack-name cloudpilot-eval-sandbox \
  --template-body file://cloudformation/sandbox-test-stack.yaml \
  --capabilities CAPABILITY_IAM CAPABILITY_NAMED_IAM

# 2. Run automated batch evaluator (intent, persona, tool allowlist & Safety Gate checks)
npm run eval:quick-actions

# 3. Teardown when finished
aws cloudformation delete-stack --stack-name cloudpilot-eval-sandbox
```

---

## AWS Setup & IAM Permissions

CloudPilot AI's reach is strictly bounded by the IAM Role and policies of the AWS connection you configure — it cannot bypass your IAM policy.

### 1. Connection Methods

- **Cross-Account IAM Role (`sts:AssumeRole` + `ExternalId` — Default & Recommended):** Start onboarding in CloudPilot to generate a unique per-customer `ExternalId`, then deploy [`cloudformation/cloudpilot-readonly-role.yaml`](cloudformation/cloudpilot-readonly-role.yaml) (attaches `SecurityAudit` + `ReadOnlyAccess`) or [`cloudformation/cloudpilot-write-role.yaml`](cloudformation/cloudpilot-write-role.yaml) and connect the resulting Role ARN. Temporary credentials are minted server-side for 1 hour (`DurationSeconds: 3600`).
- **Legacy Access Keys (Disabled by Default):** Raw IAM User access keys are rejected unless `ENABLE_LEGACY_ACCESS_KEYS="true"` is explicitly enabled in `.env`.

### 2. Permission Tiers & Automated Actions

| Role Policy | What CloudPilot Can Do | What Is Blocked |
| :--- | :--- | :--- |
| **`SecurityAudit` + `ReadOnlyAccess`** *(Read-Only)* | Audit S3/IAM/EC2/VPC, run CIS/CloudTrail/GuardDuty/Security Hub checks, map attack paths, parse CloudWatch logs, generate reports | Blocking IPs, revoking IAM keys, isolating instances, executing remediation write commands (`AccessDenied`) |
| **Remediation Role / `cloudpilot-write-role.yaml`** *(or Custom Write Policy)* | All read-only capabilities **plus** approved WAF/NACL IP blocking, security group & S3 remediation CLI runbooks, EC2 isolation, and SES/SNS alerts | Hardcoded destructive (`DESTRUCTIVE_OPERATIONS`), defense-evasion (`DEFENSE_EVASION_OPS`), and IAM privilege-escalation (`PRIVILEGE_ESCALATION_OPS`) blocklists, plus unapproved writes |

<details>
<summary><b>Custom Least-Privilege IAM Actions for Automated Features</b></summary>

| Feature Capability | Required IAM Actions |
| :--- | :--- |
| **Log Analyst & Threat Detector** | `cloudtrail:LookupEvents`, `cloudwatch:GetMetricData`, `guardduty:GetFindings` |
| **Block Malicious IPs** | `wafv2:UpdateIPSet`, `ec2:CreateNetworkAclEntry`, `ec2:ReplaceNetworkAclEntry` |
| **Incident Isolation & Snapshots** | `ec2:ModifyInstanceAttribute`, `ec2:CreateSnapshot`, `ec2:RevokeSecurityGroupIngress` |
| **Task Automator (Remediation)** | Varies per runbook (e.g., `s3:PutBucketPublicAccessBlock`, `ec2:RevokeSecurityGroupIngress`) |
| **Email Alert Engine** | `ses:GetIdentityVerificationAttributes`, `ses:SendEmail`, `sns:ListSubscriptionsByTopic` |
| **Audit Archive Verification** | `dynamodb:DescribeTable`, `s3:GetBucketObjectLockConfiguration` |

</details>

---

## Using CloudPilot AI

1. **Sign In & Connect AWS:** Open `http://localhost:8080`, sign in via `/auth`, and connect your AWS Role ARN in `/app` to exchange credentials via STS and run the **Pre-Flight IAM Check** (capability checklist). Optionally configure **AWS SNS** email alerts.
2. **Pick Scan Mode & Prompt:** Toggle **Fast Scan** or **Deep Audit** below the chat input, or click the **Quick Actions** button to load prebuilt prompts (Security Audits, Cost Analysis, Drift Detection, Incident Response, Attack Simulation, Event Automation).
3. **Watch Live Execution:** As your query runs, the UI displays the active **Skill Badge**, live execution steps (*Router -> Skills Engine -> Calling AWS API -> Safety Gate*), and streamed Markdown findings.
4. **Approve, Remediate & Export:** Review severity-ranked findings in the right sidebar (with CIS mappings and copy-ready CLI fixes), approve any queued write actions (`PendingAwsActions`), and export via **Add to S3 (WORM)**, **Download PDF**, or **Email via SNS**.
5. **Explore Routes & Control Planes:**

| Route | Purpose |
| :--- | :--- |
| **`/app`** | Main conversational workspace, Quick Actions, conversation history, and live Findings sidebar |
| **`/skills`** | Inspect built-in persona directives, run skill-targeted prompts, or build custom 6-field specialist skills |
| **`/operations`** | Manage CloudTrail event policies, cost rules, drift baselines, runbook history, and audit timelines |
| **`/compliance`** | Track compliance across CIS AWS Foundations, NIST 800-53, PCI-DSS, ISO 27001, SOC 2, and HIPAA, plus evidence exports and exceptions |
| **`/reports` & `/report/:messageId`** | Detailed audit reports and Account Health Score (starts at 100; deducts Critical -20 [max 60], High -8 [max 45], Medium -3 [max 30], Low -1 [max 15]) |
| **`/in-vpc-agent`** | Configure CloudFormation/Terraform stacks, stream live VPC events, run local tests, and execute 1-click teardowns |
| **`/team`** | Invite team members by email (including shadow accounts) to share conversations, audits, and compliance reports |
| **`/security`** | Interactive security architecture, guardrails, and threat model overview |

---

## Tech Stack & API Limits

| Layer | Technologies |
| :--- | :--- |
| **Frontend** | React 18, TypeScript, Vite, Tailwind CSS, shadcn/ui, Framer Motion, Sentry |
| **Backend & Compute** | Supabase Edge Functions (Deno) / Local Deno Gateway (`local-server.ts`) |
| **Database & Auth** | Supabase PostgreSQL (RLS + GoTrue Auth + `pg_cron`) / Local SQLite (`cloudpilot.db`) |
| **AI & Orchestration** | Anthropic Claude Sonnet 5 (Fast Scan) & Claude Opus 5 (Deep Audit) with ReAct loop |
| **Cloud & IaC** | AWS SDK for JS v3 (40+ services), Docker, Docker Compose, AWS CloudFormation, Terraform |
| **Testing** | Vitest, Playwright, automated Quick Actions evaluator (`npm run eval:quick-actions`) |

<details>
<summary><b>API Limits & Rate Limiting</b></summary>

| Limit | Value | Impact When Exceeded |
| :--- | :--- | :--- |
| Max messages per request | `100` | HTTP `400` error |
| Max message content length | `50,000` characters | HTTP `400` error |
| Max agentic loop iterations | `15` | Agent stops and returns a warning to narrow the query |
| Max AWS tool response size | `100,000` characters | Truncated with `[TRUNCATED]` marker |
| STS AssumeRole session | `1 hour` (`3600s`) | Re-assumed server-side per request; legacy keys expire after 1 hour |
| Sliding-window rate limit | Per-user / endpoint | HTTP `429` (`Rate limit exceeded`) |

</details>
