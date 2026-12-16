<div align="center">

<img src="public/favicon.svg" alt="CloudPilot AI" width="112" height="112" />

# CloudPilot AI

**Event-driven AWS cloud security operations agent for real-time auditing, investigation, and guarded remediation.**

[Live Demo](https://cloudpilot-ai.codeworker.workers.dev/) • [Technical Documentation](docs/CloudPilot_AI_Technical_Documentation.pdf) • [Security Manual](SECURITY.md) • [Quick Start](#quick-start)

</div>

---

CloudPilot AI is a conversational security assistant for AWS. You connect an AWS account, ask questions in plain English, and the agent runs real AWS API calls to audit configurations, investigate findings, and carry out approved fixes across IAM, S3, EC2, VPC, and CloudTrail.

Each request is classified by intent and handed to a specialist skill, then runs through a reasoning and tool loop powered by Claude Sonnet 5 (Fast Scan) or Claude Opus 5 (Deep Audit). AWS access uses a cross-account IAM role with a per-customer ExternalId, and the temporary session credentials are created on the server and never sent to the browser. Before any call reaches AWS, a command policy that is read-only by default, server-side UI approvals for writes, and an independent Safety Gate judge review it. A separate in-VPC agent watches CloudTrail events inside your own VPC and flags risky changes.

## Table of Contents

- [Key Features](#key-features)
- [System Architecture](#system-architecture)
- [Intent Routing and Skills](#intent-routing-and-skills)
- [In-VPC Mini Agent](#in-vpc-mini-agent)
- [Tech Stack](#tech-stack)
- [Quick Start](#quick-start)
- [AWS Setup and IAM Permissions](#aws-setup-and-iam-permissions)
- [Usage](#usage)
- [Technical Documentation](#technical-documentation)

---

## Key Features

- **Live AWS auditing.** Runs authenticated AWS SDK v3 calls across 45 AWS service clients and maps findings to CIS AWS Foundations Benchmark v3.0 controls, with compliance tracking for NIST 800-53, PCI DSS, ISO 27001, SOC 2, and HIPAA.
- **Intent routing and specialist skills.** Classifies each query into one of 10 intents, activates the matching specialist persona, and limits the tools the model can call to that domain. Custom skills can be added in `/skills`.
- **Two scan modes.** Fast Scan uses Claude Sonnet 5 for quick checks, and Deep Audit uses Claude Opus 5 for multi-pass analysis such as CIS evaluations and privilege escalation paths.
- **Layered Safety Gate.** Blocks destructive, defense-evasion, and privilege-escalation operations, requires a stored UI approval for other writes, and sends remaining proposed changes to a Claude Safety Gate judge.
- **Server-side credentials.** Assumes the customer role with a per-customer ExternalId for one-hour sessions, checks permissions up front with IAM policy simulation, and stores connection secrets encrypted with AES-256-GCM.
- **Operations and scheduled automation.** Manages event response policies, drift baselines, cost anomaly rules, and runbooks from `/operations`, with `pg_cron` schedules handled by `guardian-scheduler`.
- **In-VPC event monitoring.** An EventBridge and Lambda agent deployed inside your VPC evaluates CloudTrail changes such as open SSH or RDP ports, S3 exposure, and IAM updates, and streams the results back to CloudPilot.
- **Reports, audit trail, and alerts.** Produces severity-ranked findings with copy-ready CLI fixes and an Account Health Score, exports PDF reports, records executions in CloudWatch Logs and an S3 Object Lock archive, and sends alerts through SNS, Slack, and PagerDuty.

---

## System Architecture

<div align="center">
  <img src="docs/images/architecture-overview.png" alt="CloudPilot AI End-to-End System Architecture" width="100%" />
  <br />
  <strong>Figure 1. CloudPilot AI System Architecture</strong>
</div>

### How a Request Flows

1. **Sign in and connect.** The user signs in to the React console and connects an AWS account with a cross-account role ARN. `aws-exchange-credentials` generates the per-customer ExternalId and runs a permission preflight.
2. **Resolve credentials.** `aws-agent` checks the user's session, loads the stored connection, and assumes the customer role server-side for a one-hour session.
3. **Classify and prepare.** The intent classifier picks one of 10 intents, and the skills engine adds the matching persona and tool scope before the model loop starts.
4. **Plan tool calls.** Claude Sonnet 5 or Claude Opus 5 proposes AWS tool calls, for up to 15 loop iterations.
5. **Check safety.** The command policy and the Safety Gate judge review the proposed calls. Writes that need approval wait for the user to approve them in the UI.
6. **Route and execute.** Approved calls go through `aws-agent-tools` to `aws-agent-scanner` or `aws-agent-ops`, which run the AWS SDK v3 calls through `aws-executor`.
7. **Record and respond.** Results return to the model, executions are logged to CloudWatch Logs and the S3 Object Lock archive, and the answer streams back to the console with findings and execution steps.

### Runtime Modes

| Environment | Auth and compute | Database | Scheduled automation |
| :--- | :--- | :--- | :--- |
| Cloud | Supabase Auth (JWT, MFA, SSO) and Supabase Edge Functions on Deno | Supabase PostgreSQL with row-level security | `pg_cron` and `pg_net` call `guardian-scheduler` |
| Local / Docker | Local Deno gateway (`local-server.ts`, port 54321) emulating Supabase Auth and PostgREST | SQLite (`cloudpilot.db`) | Runs the same function logic locally |

---

## Intent Routing and Skills

<div align="center">
  <img src="docs/images/intent-skills-safety-pipeline.png" alt="Intent Routing, Skills, and Safety Gate Pipeline" width="100%" />
  <br />
  <strong>Figure 2. Intent Routing, Skills, and Safety Gate Pipeline</strong>
</div>

| Intent | Skill | Example query |
| :--- | :--- | :--- |
| `security_audit` | Security Audit Specialist | "Audit my S3 buckets for public access" |
| `cost_analysis` | FinOps Cost Analyst | "Where am I wasting money?" |
| `drift_detection` | Drift Detection Engineer | "Show overnight drift" |
| `org_management` | AWS Organizations Expert | "Which accounts lack MFA?" |
| `ops_automation` | Incident Response Operator | "Run incident response playbook" |
| `attack_simulation` | Red Team Simulation Expert | "Simulate privilege escalation" |
| `event_automation` | Event Automation Specialist | "If anyone opens port 22, close it" |
| `monitoring` | CloudWatch Monitoring Specialist | "Check CloudWatch alarms for CIS 4.x" |
| `direct_query` | Direct Query Agent | "List my EC2 instances in us-east-1" |
| `general` | General Cloud Security Assistant | Multi-domain or ambiguous queries |

The `/skills` page shows the built-in personas, offers presets such as Kubernetes & EKS Cluster Hardener, HIPAA Cloud Health Data Guard, and Serverless FinOps Scout, and lets you write custom keyword-triggered skills with a scoped tool list.

---

## In-VPC Mini Agent

<div align="center">
  <img src="docs/images/in-vpc-mini-agent.png" alt="CloudPilot In-VPC Mini Agent Architecture" width="100%" />
  <br />
  <strong>Figure 3. CloudPilot In-VPC Mini Agent</strong>
</div>

The in-VPC agent (`deploy/lambda/handler.ts`) runs as a Lambda function in your own VPC. An EventBridge rule sends it CloudTrail mutation events, and it evaluates security group rules that open ports such as 22 or 3389 to 0.0.0.0/0, S3 bucket access changes, and IAM access key or policy changes. Each event gets a severity and is flagged, and the agent sends the result to CloudPilot as telemetry.

- **CloudFormation:** [`deploy/cloudformation/cloudpilot-in-vpc.yaml`](deploy/cloudformation/cloudpilot-in-vpc.yaml)
- **Terraform:** [`deploy/terraform/`](deploy/terraform/), including CloudWatch Logs retention and an SQS dead-letter queue
- **UI:** `/in-vpc-agent` generates deployment snippets for your VPC and region, runs local test events, and gives teardown commands

---

## Tech Stack

| Layer | Technologies |
| :--- | :--- |
| Frontend | React 18, TypeScript, Vite, Tailwind CSS, shadcn/ui, Framer Motion, Sentry |
| Backend | Supabase Edge Functions (Deno), local Deno gateway (`local-server.ts`) |
| Database and auth | Supabase PostgreSQL with RLS, Supabase Auth, `pg_cron`; local SQLite (`cloudpilot.db`) |
| AI | Anthropic Claude Sonnet 5 (Fast Scan) and Claude Opus 5 (Deep Audit) |
| Cloud and IaC | AWS SDK for JS v3, Docker Compose, AWS CloudFormation, Terraform |
| Hosting | Cloudflare Workers static assets for the frontend |
| Testing | Vitest, Deno tests, Playwright, Quick Actions evaluator (`npm run eval:quick-actions`) |

---

## Quick Start

**Prerequisites:** an [Anthropic API key](https://console.anthropic.com/), plus Docker with Docker Compose, or Node.js 18+ and Deno for a native setup.

### Docker (recommended)

```sh
git clone https://github.com/ritvikindupuri/CloudPilot-AI---AWS-Security-Agent.git
cd CloudPilot-AI---AWS-Security-Agent
cp .env.example .env
# Set ANTHROPIC_API_KEY and CREDENTIAL_VAULT_KEY (at least 32 characters)
docker compose up --build
```

Open http://localhost:8080. The frontend runs on port 8080 and the local Deno gateway on port 54321.

### Native

```sh
npm install
cp .env.example .env
npm run dev
```

`.env.example` lists every supported variable, including optional model overrides (`ANTHROPIC_MODEL`, `ANTHROPIC_DEEP_MODEL`), the platform credentials used to assume customer roles (`CLOUDPILOT_AWS_*`), `ALLOWED_ORIGINS`, and `ENABLE_LEGACY_ACCESS_KEYS`.

### Evaluation sandbox

```sh
aws cloudformation create-stack \
  --stack-name cloudpilot-eval-sandbox \
  --template-body file://cloudformation/sandbox-test-stack.yaml \
  --capabilities CAPABILITY_IAM CAPABILITY_NAMED_IAM

npm run eval:quick-actions

aws cloudformation delete-stack --stack-name cloudpilot-eval-sandbox
```

The free-tier compatible sandbox stack creates sample test resources so the Quick Actions evaluator can check intent routing, skills, tool scoping, and the Safety Gate without touching production. Results are in [QUICK_ACTIONS_EVALUATION_REPORT.md](QUICK_ACTIONS_EVALUATION_REPORT.md).

---

## AWS Setup and IAM Permissions

CloudPilot can only do what the IAM role of the connected AWS account allows.

- **Cross-account IAM role (recommended).** Start onboarding in CloudPilot to get a per-customer ExternalId, deploy [`cloudformation/cloudpilot-readonly-role.yaml`](cloudformation/cloudpilot-readonly-role.yaml) (SecurityAudit and ReadOnlyAccess) or [`cloudformation/cloudpilot-write-role.yaml`](cloudformation/cloudpilot-write-role.yaml), and connect the role ARN.
- **Legacy access keys.** IAM user access keys are rejected unless `ENABLE_LEGACY_ACCESS_KEYS="true"` is set.

| Role | What CloudPilot can do |
| :--- | :--- |
| Read-only role (SecurityAudit and ReadOnlyAccess) | Audits, CIS, CloudTrail, GuardDuty, and Security Hub checks, attack path mapping, log analysis, and reports |
| Write role (`cloudpilot-write-role.yaml`) | Everything above, plus approved fixes such as security group rule changes, S3 public access blocks, encryption, and versioning, and enabling GuardDuty, Security Hub, and CloudTrail logging. IP blocking and instance isolation need a custom write policy. Destructive, defense-evasion, and privilege-escalation operations stay blocked, and writes need approval |

---

## Usage

1. Sign in at `/auth` and connect your AWS role ARN in `/app`. CloudPilot runs the permission preflight and shows which actions the role can perform.
2. Choose **Fast Scan** or **Deep Audit**, or pick a prompt from **Quick Actions**.
3. Follow the live execution steps and the active skill badge while the answer streams in.
4. Review findings in the sidebar, approve any queued write actions, and export with **Add to S3 (WORM)**, **Download PDF**, or **Email via SNS**.

| Route | Purpose |
| :--- | :--- |
| `/app` | Chat workspace, Quick Actions, conversation history, and findings sidebar |
| `/skills` | Built-in personas and custom skills |
| `/operations` | Event policies, cost rules, drift baselines, runbooks, and audit history |
| `/compliance` | Compliance tracking, evidence exports, and exceptions |
| `/reports`, `/report/:messageId` | Audit reports and Account Health Score |
| `/in-vpc-agent` | In-VPC agent deployment, events, and teardown |
| `/team` | Team invitations and shared reports |
| `/billing` | Subscription and billing |
| `/security` | Security architecture and guardrails overview |

<details>
<summary><b>API limits</b></summary>

| Limit | Value |
| :--- | :--- |
| Messages per request | 100 |
| Message length | 50,000 characters |
| Agent loop iterations | 15 |
| AWS tool response size | 100,000 characters, then truncated |
| STS session | 1 hour |
| Rate limit | Per user and endpoint, returns HTTP 429 when exceeded |

</details>

---

## Technical Documentation

The full technical documentation, covering the components, credential handling, intent routing, the Safety Gate, tool routing, audit logging, deployment, and tests, is available as a PDF:

**[CloudPilot AI Technical Documentation (PDF)](docs/CloudPilot_AI_Technical_Documentation.pdf)**

For the security design and threat model, see [SECURITY.md](SECURITY.md), [SECURITY_HARDENING.md](SECURITY_HARDENING.md), and [THREAT_MODEL.md](THREAT_MODEL.md).
