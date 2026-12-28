<p align="center">
  <img src="docs/assets/banner.svg" alt="vibecheck: the vibe-coded agent that checks vibe-coded apps" width="100%">
</p>

<h3 align="center">An AI that reviews the apps another AI wrote.<br>It's vibes all the way down, but at least these vibes run <code>gitleaks</code>.</h3>

<p align="center">
  <b><a href="https://vibecheck.makeiton.de/">Try it online: vibecheck.makeiton.de</a></b><br>
  Paste a public GitHub repo and get the report in a few minutes. No sign-up.
</p>

<p align="center">
  <img alt="Python 3.12+" src="https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white">
  <img alt="Report only" src="https://img.shields.io/badge/mode-report--only-2ea44f">
  <img alt="AWS Bedrock AgentCore" src="https://img.shields.io/badge/AWS-Bedrock%20AgentCore-FF9900?logo=amazonwebservices&logoColor=white">
  <img alt="OpenRouter" src="https://img.shields.io/badge/LLM-OpenRouter-6467F2">
  <img alt="Scanners" src="https://img.shields.io/badge/scanners-gitleaks%20%C2%B7%20trivy%20%C2%B7%20semgrep-0a7bbb">
  <a href="https://github.com/astral-sh/ruff"><img alt="Ruff" src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json"></a>
  <a href="LICENSE"><img alt="License: FSL-1.1-ALv2" src="https://img.shields.io/badge/license-FSL--1.1--ALv2-blueviolet"></a>
  <img alt="Vibes" src="https://img.shields.io/badge/vibes-immaculate-ff69b4">
</p>

<p align="center">
  <a href="https://vibecheck.makeiton.de/">🌐 Try it online</a> ·
  <a href="#-getting-started">🚀 Getting started</a> ·
  <a href="#-how-it-works">🧠 How it works</a> ·
  <a href="#-what-it-checks">🔎 What it checks</a> ·
  <a href="#-configuration">🔧 Configuration</a> ·
  <a href="#-add-a-check">🧩 Add a check</a> ·
  <a href="#-license">📄 License</a>
</p>

---

vibecheck verifies apps (GitHub repos, any language) for **security, compliance, privacy,
maintainer ownership and documentation**. It is **report-only**: it never changes the scanned repo.

Facts come from deterministic scanners (gitleaks, trivy, semgrep) and repo/GitHub metadata. An LLM
is optional and only used for judgment calls (README quality, duplicate-application search,
executive summary). LLM judgments never fail a check, they only ask for human review.

## 🧠 How it works

```mermaid
flowchart LR
    A["📦 GitHub repo<br/>or local folder"] --> B["🔒 Read-only clone"]
    B --> C{"Checks"}
    C --> D["🛡️ Scanners<br/>gitleaks · trivy · semgrep"]
    C --> E["🗂️ Repo and GitHub<br/>metadata"]
    C --> F["🤖 LLM judgment<br/>optional"]
    D --> G["📝 Report<br/>Markdown + JSON"]
    E --> G
    F --> G
    G --> H{{"⚖️ Verdict"}}
```

The verdict follows from the check results:

```mermaid
flowchart TD
    S["All check results"] --> Q1{"High or critical<br/>check failed?"}
    Q1 -- yes --> R["🚫 rejected"]
    Q1 -- no --> Q2{"Any check<br/>errored?"}
    Q2 -- yes --> I["❓ incomplete"]
    Q2 -- no --> Q3{"Any fail or<br/>needs_review?"}
    Q3 -- yes --> C["⚠️ approved_with_conditions"]
    Q3 -- no --> A["✅ approved"]
```

## 🔎 What it checks

| | Category | Examples |
|---|---|---|
| 🔐 | **Security** | Secrets in code and git history, vulnerable dependencies, static analysis, Dockerfile/Terraform/Kubernetes misconfigurations, lockfiles, hallucinated packages, committed `.env`/key files, GitHub Actions hardening |
| 👥 | **Maintainer** | CODEOWNERS, declared owner, recent activity, bus factor, branch protection, Dependabot/Renovate, CI, tests, not archived |
| 📚 | **Documentation** | README, README quality (LLM), SECURITY.md, architecture/runbook docs, **owner and support contact**, owner and support on the **web page** |
| ⚖️ | **Compliance** | License declared, forbidden dependency licenses (AGPL, SSPL, ...) |
| 🕵️ | **Privacy** | Data classification declared, personal-data and tracker indicators, privacy and retention docs, sensitive values in logs |
| 🧭 | **Governance** | Does an application with the same features already exist? (CNCF Landscape, GitHub, internal catalogs) |

Run `vibecheck checks` for the full list with IDs, severities and framework mappings (OWASP ASVS,
GDPR, SOC 2, ISO 27001, NIS2, Cyber Resilience Act, internal policy). Every report also has an indicative **Regulatory coverage** table for NIS2, CRA and ISO 27001 (evidenced, gap, needs review, no automated check), with a short LLM comment when an LLM is on. It is technical evidence only, not a compliance statement. Details of the less obvious checks are
[further down](#-checks-beyond-scanners).

Every report also has a **score** from 0 to 100. A passed check earns its severity weight
(critical 10, high 5, medium 2, low 1, info 0), "needs review" earns half. A failed check earns
partial credit by its number of findings: one finding half, two to five a quarter, more nothing, so
one root Dockerfile is not the same as eighty injection findings. Checks that are n/a, disabled,
skipped or waived do not count, and neither do errored checks (the score is then `incomplete`).
Serious failures are not capped, they are flagged: a failed critical check turns the score red with
a "Critical issue" badge, a failed high check adds a "High-severity issue" badge, so a repository
can be at 80% and still show that it has a critical finding. The score is in `report.json`
(`score`, with `critical_failures` and `high_failures`), the Markdown, HTML and PDF reports, and the
CLI output. The verdict stays in the JSON for CI (`--fail-on`);
`to_html(report, show_verdict=False)` leaves it out of a report.

**Test, example and docs files do not fail checks.** Findings in tests, fixtures, examples,
docs (`*.md`, `*.rst`, `*.adoc`) and templates are still listed, but at low severity or as
"needs review": committed keys under `tests/` (SEC-007), secrets there or in shipped sample
config such as `defaults/` (SEC-001), vulnerable dependencies in `examples/` manifests (SEC-002)
and static-analysis findings (SEC-003). Low-confidence secret rules (`generic-api-key`,
`curl-auth-header`) are "needs review" everywhere. The definition lives in
`vibecheck/core/paths.py`.

**One problem, one check.** SEC-003 ignores semgrep rules that other checks own: secrets
(SEC-001), GitHub Actions and Dependabot (SEC-008, MNT-006) and Dockerfiles (SEC-004). Trivy's
"runs as root" (DS-0002) and "apt-get without --no-install-recommends" (DS-0029) are hardening
advice (medium), not high misconfigurations. Five or more high-severity static-analysis findings
in application code make SEC-003 a critical failure: dozens of injection findings are not the same
as one weak hash. Only injection-class findings count for that (SQL, command, code and template
injection, path traversal, XXE, unsafe deserialisation, by the CWE semgrep reports). Semgrep rules
outside its `security` category (correctness, portability, best practice) are listed at low
severity.

**Organisation defaults count.** A `SECURITY.md` in the owner's `.github` repository (GitHub's
organisation-wide default) passes DOC-003. Contributors (MNT-004) are counted from `git log`, bots
excluded. Privacy indicators need a real field name (`passport_number`, not the `passport` auth
library), and a single indicator without a declared classification is "needs review".

Check statuses in a report:

| Status | Meaning |
|---|---|
| ✅ `pass` | Requirement met |
| ❌ `fail` | Requirement not met (can reject, depending on severity) |
| 👀 `needs_review` | A human should look. LLM judgments and heuristics end up here |
| ➖ `not_applicable` | The check does not apply to this app |
| 🤝 `waived` | Waived by the repo with a reason, approver and expiry date |
| 🚫 `disabled` | Not selected by an active framework or turned off by the org |
| ⏭️ `skipped` | Could not run for a harmless reason (LLM off, no GitHub data) |
| 💥 `error` | A scanner or check crashed. The result is unknown |

## 🚀 Getting started

Pick one path. Both use the same code and the same checks.

| | 💻 A. Run locally with OpenRouter | ☁️ B. Deploy to AgentCore with Bedrock |
|---|---|---|
| Use it for | Trying it out, scanning from your laptop or CI | A shared service others can call |
| LLM | Any model on OpenRouter | Any Bedrock model you have access to |
| Needs | Python 3.12+, scanners, OpenRouter API key | AWS account, Node.js 20.12+ (no local Docker) |

```mermaid
flowchart LR
    GH["GitHub repos"] --> CLI
    GH --> RT
    subgraph A["💻 Path A: local"]
        CLI["vibecheck CLI"] --> ORT["OpenRouter<br/>any model"]
    end
    subgraph B["☁️ Path B: AWS"]
        RT["AgentCore Runtime<br/>(container)"] --> BR["Amazon Bedrock"]
    end
```

Scans without an LLM work in both paths. Only DOC-002 (README quality), GOV-001 (existing
applications) and the executive summary need one.

### 🔑 GitHub access (both paths)

Public repos need nothing. For private repos, use a read-only credential:

- Locally: `gh auth login`, or `export GITHUB_TOKEN=...` (a fine-grained token with read access to
  Contents and Metadata on the repos you scan).
- Without a token, GitHub metadata checks (branch protection, archived) are skipped, and GitHub
  rate limits are low.

### 💻 A. Run locally with OpenRouter

**1. Install**

```bash
git clone <this repo> && cd vibecheck-agent
python3 -m venv .venv && source .venv/bin/activate        # Python 3.12 or newer
pip install -e ".[agent]"
```

The scanners are separate programs. A missing scanner makes its check report `error`, so install them:

```bash
brew install gitleaks trivy     # macOS, and Linux with Homebrew
pip install semgrep
```

Without Homebrew, download the binaries from the
[gitleaks releases](https://github.com/gitleaks/gitleaks/releases) and
[trivy releases](https://github.com/aquasecurity/trivy/releases) pages, or follow the
[trivy installation guide](https://trivy.dev/latest/getting-started/installation/), and put them on
your `PATH`. The `Dockerfile` shows the exact download commands for Linux.

**2. Try it without an LLM**

```bash
vibecheck checks                                        # lists all checks and frameworks
vibecheck scan octocat/Hello-World --ref master         # a public repo
vibecheck scan ./path/to/local/app                      # or a local directory
```

The report is printed as Markdown. Add `--out reports/` to write `report.md`, `report.json` and
`report.html`, and `--pdf` for `report.pdf` as well (needs `pip install "vibecheck[pdf]"`).
Trivy downloads its vulnerability database on first use, so the first scan is slower.

**3. Turn on the LLM with OpenRouter**

Create an API key at <https://openrouter.ai/keys> and pick a model slug from
<https://openrouter.ai/models> (for example `provider/model-name`).

```bash
export OPENROUTER_API_KEY=sk-or-...
vibecheck scan owner/repo --llm --provider openrouter --model-id <model-slug> --out reports/
```

The report header shows the provider and model used, and the README-quality and
existing-applications checks now run instead of being `skipped`.

Example with Amazon's open-weight Ergo model ([`amazon/ergo-1.0`](https://openrouter.ai/amazon/ergo-1.0)):

```bash
export OPENROUTER_API_KEY=sk-or-...
vibecheck scan octocat/Hello-World --ref master --llm --provider openrouter --model-id amazon/ergo-1.0 --out reports/
```

Or in `vibecheck.yaml`:

```yaml
llm_enabled: true
model:
  provider: openrouter
  model_id: amazon/ergo-1.0
```

**4. Make it permanent**

```bash
cp vibecheck.example.yaml vibecheck.yaml
```

Edit `vibecheck.yaml`:

```yaml
llm_enabled: true
model:
  provider: openrouter
  model_id: <model-slug>
```

```bash
export VIBECHECK_CONFIG=$PWD/vibecheck.yaml      # or pass --config on every call
vibecheck scan owner/repo
```

<details>
<summary><b>💡 Good to know (OpenRouter)</b></summary>

- OpenRouter sends the README, file names and check findings to OpenRouter and the model vendor. By
  default `model.openrouter_deny_data_collection: true` asks OpenRouter to route only to providers
  that do not retain prompts.
- `allowed_providers` blocks OpenRouter for apps whose `.vibecheck.yaml` declares
  `data_classification: personal` or `confidential`. Such a scan stops with
  `error: provider 'openrouter' is not allowed ...`. Use Bedrock for them, or change the policy
  in your org config if your compliance team agrees.
- Other one-line errors you may see: `no model_id configured` (pass `--model-id` or set
  `VIBECHECK_MODEL_ID`) and `OPENROUTER_API_KEY is not set`.

</details>

### ☁️ B. Deploy to AgentCore with Bedrock

This builds the container in AWS (CodeBuild), so you do not need Docker locally. The project in
`deploy/` is already set up for the AgentCore CLI. It builds the repo's `Dockerfile` (arm64, with git,
gitleaks, trivy and semgrep) and runs `src/vibecheck/entrypoints/agentcore.py`.

**1. Prerequisites**

- The [AWS CLI v2](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html).
  The steps below use `aws` for credential checks, model lookups and clean up.
- AWS credentials for the target account (check with `aws sts get-caller-identity`) and a region
  where AgentCore Runtime is available.
- Permission to create the resources listed under [AWS resources a deploy creates](#aws-resources-a-deploy-creates).
  The deploy bootstraps CDK and creates IAM roles, KMS keys, S3, ECR, CodeBuild, Lambda,
  CloudFormation stacks, SSM parameters, CloudWatch log groups and the AgentCore runtime. There is no
  published minimal policy for this. The simplest way is `AdministratorAccess` in a dedicated or
  sandbox account. Callers who only run scans need just `bedrock-agentcore:InvokeAgentRuntime`
  on the runtime.
- Access to a Bedrock model in that region. Find model or inference profile IDs in the Bedrock
  console, or with `aws bedrock list-inference-profiles --region <region>`. If the first scan
  reports access denied, follow the Bedrock model access steps for that model.
- Node.js 20.12 or newer.

**2. Install the AgentCore CLI**

```bash
npm install -g @aws/agentcore
agentcore --version
```

If this prints an error, an older Python `agentcore` command from the
`bedrock-agentcore-starter-toolkit` pip package is shadowing it. Run
`pip uninstall bedrock-agentcore-starter-toolkit` and open a new terminal.

**3. Configure the model**

Edit `deploy/vibecheck.yaml`. It is baked into the image as the org config.

```yaml
llm_enabled: true
model:
  provider: bedrock
  model_id: <bedrock model id or inference profile id>
  region: <region with model access>
```

Example with Amazon Ergo (`amazon.ergo-1.0`). It has no in-Region access, so use an inference
profile ID. Ergo always reasons and needs an output limit of at least 8192 tokens:

```yaml
llm_enabled: true
model:
  provider: bedrock
  model_id: us.amazon.ergo-1.0     # or global.amazon.ergo-1.0
  region: us-east-1
  max_tokens: 20480                # 8192 is the minimum for Ergo, large checks can need more
  temperature: null                # Ergo rejects the temperature field
```

`us.amazon.ergo-1.0` keeps requests in US Regions. `global.amazon.ergo-1.0` may route to any
commercial Region, and Bedrock has no `eu.` profile for Ergo, so there is no EU-only option. See
the [Ergo model card](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-amazon-ergo-1-0.html)
for the Regions each profile serves.

Leave `llm_enabled: false` to deploy a scanner-only agent first.

**4. Deploy**

```bash
cd deploy
agentcore deploy --region <region>
```

The deploy writes your AWS account ID and region to `deploy/agentcore/aws-targets.json` and
`deploy/agentcore/.cli/deployed-state.json`. Both files are in `deploy/.gitignore`, so they stay
local and are not committed.

The first deploy bootstraps CDK in the account, builds the image in CodeBuild, and creates the
runtime, its IAM execution role (with `bedrock:InvokeModel`) and CloudWatch logging. It takes
several minutes. Afterwards:

```bash
agentcore status
```

**5. Scan something**

```bash
agentcore invoke --runtime scanner --payload '{"repo": "octocat/Hello-World", "ref": "master"}'
```

In PowerShell, escape the inner quotes, otherwise the runtime receives invalid JSON and returns a 400:

```powershell
agentcore invoke --runtime scanner --payload '{\"repo\": \"octocat/Hello-World\", \"ref\": \"master\"}'
```

To save the report as a Markdown file you can open in a preview, write the response to a file and
extract the `markdown` field (PowerShell):

```powershell
agentcore invoke --runtime scanner --payload '{\"repo\": \"octocat/Hello-World\", \"ref\": \"master\"}' --output-file report.json
(Get-Content report.json -Raw | ConvertFrom-Json).markdown | Set-Content report.md -Encoding utf8
```

The payload accepts `repo` (`owner/name` or a `https://github.com/...` URL), and optionally `ref`,
`frameworks` (extra frameworks to enable, for example `["soc2"]`) and `llm` (`true` or `false` to
override `llm_enabled`). The response is JSON with `verdict`, `markdown` (the report) and `report`
(the structured report). Other callers need the `bedrock-agentcore:InvokeAgentRuntime` permission
on the runtime. The model and provider can only be changed in `deploy/vibecheck.yaml`, never by
the payload or the scanned repo.

**6. Logs and changes**

```bash
agentcore logs runtime --since 30m
```

After editing `deploy/vibecheck.yaml` or any code, run `agentcore deploy` again.

<details>
<summary><b>💡 Good to know (AgentCore)</b></summary>

- **Private repos:** the runtime needs a `GITHUB_TOKEN`. Environment variables in
  `deploy/agentcore/agentcore.json` (`envVars`) are stored in plain text in the project and the
  CloudFormation stack, and vibecheck does not read secrets from Secrets Manager yet. Until it
  does, use a fine-grained read-only token limited to the repos you scan, never commit it, and
  rotate it. Public repos need no token.
- **Network:** the runtime needs outbound internet access to GitHub, trivy's vulnerability
  database, semgrep's rule registry, PyPI/npm/crates.io (SEC-006) and `landscape.cncf.io` (GOV-001).
  The default `PUBLIC` network mode has it. If you move to a VPC, allow these.
- **OpenRouter instead of Bedrock on AgentCore:** set `provider: openrouter` in
  `deploy/vibecheck.yaml` and add `OPENROUTER_API_KEY` to `envVars`, with the same secret
  caveat as above.
- **Test the image locally:**
  `docker build --platform linux/arm64 -t vibecheck . && docker run --rm -p 8080:8080 vibecheck`,
  then `curl -s -XPOST localhost:8080/invocations -H 'Content-Type: application/json' -d '{"repo":"octocat/Hello-World","ref":"master"}'`.
  (For the local Bedrock or OpenRouter calls, pass credentials with `-e`.)
- **Bedrock locally with `aws login`:** credentials from `aws login` need
  `pip install "botocore[crt]"`, otherwise boto3 fails with "Using the login credential provider
  requires an additional dependency".
- **Tear down:** see step 7, Clean up, below.

</details>

#### AWS resources a deploy creates

You do not create or configure these yourself. `agentcore deploy` creates them, and they are needed
for this setup. The list comes from the CloudFormation stacks of a real deploy.

| Where | Resource | Why it is needed |
|---|---|---|
| Stack `AgentCore-<project>-default` | AgentCore runtime and its IAM execution role | Runs the scanner and calls Bedrock (`bedrock:InvokeModel`) |
| | ECR repository and a KMS key | Stores the container image. AgentCore Runtime starts containers from ECR |
| | CodeBuild project, a Lambda function and IAM roles | Build the image in AWS, so you need no local Docker |
| | CloudWatch log groups | Runtime and build logs |
| Stack `CDKToolkit` (once per account and Region) | S3 bucket and a KMS key | Stage the build source that the deploy uploads |
| | ECR repository, IAM roles, SSM parameter | CDK bootstrap resources used by every CDK deploy |

The scanner needs `git`, `gitleaks`, `trivy` and `semgrep`, which only a container image can
provide, so ECR and CodeBuild cannot be skipped in this setup. AgentCore also supports direct code
deployment without a container. That would avoid ECR and CodeBuild, but all four tools would have to
be packaged in the zip. This project does not do that and it is untested. Resources that stay after
removing the stacks are listed in Clean up below.

**7. Clean up**

An idle runtime costs nothing, but a deploy leaves a CloudFormation stack, an ECR image and a build
project. To remove everything the deploy created, run this in `deploy/`:

```bash
agentcore remove all --yes
agentcore deploy --yes --region <region>      # deploys the empty project, which deletes the stack
git checkout agentcore/agentcore.json         # restore the project file for a later redeploy
```

This deletes the runtime, its IAM execution role and the CodeBuild project. These stay behind:

- **Runtime log group.** CloudFormation keeps it. Find and delete it:
  ```bash
  aws logs describe-log-groups --region <region> --log-group-name-prefix /aws/bedrock-agentcore/runtimes/ --query "logGroups[].logGroupName"
  aws logs delete-log-group --region <region> --log-group-name <name from the list>
  ```
- **CDK bootstrap resources** (the `CDKToolkit` stack with its staging S3 bucket and ECR repo, which
  hold the uploaded build source and the image). They cost cents per month and other CDK projects in
  the account may use them. Delete them only if nothing else does. Check the stack's resources and
  its deletion behavior first. The default bootstrap template retains the bucket and the ECR repo
  when the stack is deleted, so delete those two yourself:
  ```bash
  aws cloudformation describe-stack-resources --region <region> --stack-name CDKToolkit --query "StackResources[].[ResourceType,PhysicalResourceId]" --output text
  aws cloudformation delete-stack --region <region> --stack-name CDKToolkit
  aws ecr delete-repository --region <region> --repository-name <assets repo> --force
  ```
  The staging bucket is versioned, so empty it including old versions (S3 console, "Empty") before
  deleting it.

## 🖥️ CLI reference

```bash
vibecheck checks                                   # list checks and frameworks
vibecheck scan owner/repo --out reports/
vibecheck scan owner/repo --out reports/ --pdf    # also report.pdf
vibecheck scan ./local/dir -c vibecheck.example.yaml
vibecheck scan owner/repo --only-framework gdpr    # per-framework view of one scan
vibecheck scan owner/repo -f soc2                  # enable an extra framework for this run
vibecheck scan owner/repo --fail-on rejected       # exit 1 for CI
```

Exit code 2 means the scan could not run (bad config, missing key, provider not allowed).

### Embedding vibecheck

Programs that run scans themselves, such as a web service, should import only `vibecheck.api`.
It is versioned (`api.API_VERSION`); all other modules are internal.

```python
from vibecheck import api

slug = api.parse_github_repo("https://github.com/octocat/Spoon-Knife")  # None if invalid
report = api.scan_github(slug, "<40-char commit SHA>", time_budget_seconds=600)
html, pdf = api.render_html(report), api.render_pdf(report)
```

## 🔧 Configuration

```mermaid
flowchart LR
    D["Defaults"] --> O["🏢 Org config<br/>vibecheck.yaml"]
    O --> R["📄 Repo config<br/>.vibecheck.yaml"]
    R --> F["⌨️ CLI flags"]
```

Later layers win, within the limits the org sets. Examples: `vibecheck.example.yaml` (org) and
`.vibecheck.example.yaml` (repo).

- A check runs if it maps to an active framework (or is locked, or has no mapping).
- `auto_frameworks` switches frameworks on by the app's declared `data_classification`.
- Repo configs can add frameworks and waive checks. A waiver needs `reason`, `approved_by` and a
  future `expires`, otherwise it is ignored with a warning. Waivers appear in the report.
- The org config can `lock` checks and frameworks so repos cannot disable them.
- Repo config has no `model` section. The scanned repo can never choose the provider or model. They
  come from the org config, and whoever runs the CLI can override them with `--provider`,
  `--model-id` or `VIBECHECK_MODEL_ID`.
- With `--ref`, `.vibecheck.yaml` is read from the default branch so a branch cannot waive its own findings.

### 🤖 Model providers

| Provider | How | Credentials |
|---|---|---|
| `bedrock` | Strands `BedrockModel` | AWS credentials / IAM role, `region` in config |
| `openrouter` | Strands `OpenAIModel` against `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` |

`allowed_providers` in the org config restricts which providers may see code of apps with a given
data classification (default: `personal` and `confidential` only via Bedrock). The provider and
model are recorded in each report. Add a provider in `models/factory.py` and `ModelConfig`.

## 🔬 Checks beyond scanners

- **MNT-002 owner and PRV-001 data classification need no `.vibecheck.yaml`.** The owner is read
  from `manifest.owner`, then CODEOWNERS, the package author or maintainers (`package.json`,
  `pyproject.toml`, `Cargo.toml`; template placeholders are ignored) and a README owner line. If
  only the GitHub account is known (or, in a local scan, the git remote or main author), the
  check still passes and suggests naming a team, so a repository is never penalised for having no
  `.vibecheck.yaml`. A missing classification fails
  only when the code shows personal-data or tracker indicators. Either way the finding carries a
  one-line `manifest: {...}` snippet to paste into `.vibecheck.yaml`.
- **DOC-005 owner and support:** README/SUPPORT/CONTRIBUTING must name an owner with a contact and
  describe a support channel.
- **DOC-006 web page:** for apps with a web UI or `manifest.homepage`, the UI sources and the live
  page must identify the owner/operator (imprint, "operated by", copyright) and offer a support or
  contact link. The homepage comes from the scanned repo, so it is fetched only over https, only
  from public IP addresses (no loopback, private or metadata addresses), with redirects re-checked.
- **GOV-001 existing applications:** the LLM derives the app's purpose from the README. The check
  then ranks the CNCF Landscape (about 2,450 projects, cached), GitHub search results and optional
  internal catalogs (`duplication.catalog_files`) and the LLM judges the overlap. It lists
  candidates for a build-or-reuse decision and never fails. For `confidential` apps GitHub search is
  skipped, so no search terms derived from the app leave your environment. The README itself goes
  to the configured model, so `allowed_providers` applies.
- **SEC-006 dependencies exist:** looks up PyPI, npm (unscoped) and crates.io names to catch
  packages that an AI assistant invented. Private packages need a waiver. Needs internet access.

## 🧩 Add a check

1. Add `src/vibecheck/policies/checks/xyz-001.yaml` (id, category, severity, `implementation`, `mappings`).
2. Implement a function decorated with `@register("<implementation>")` in `src/vibecheck/checks/`
   that returns an `Outcome`.
3. `pip install -e ".[dev]" && pytest`.

Framework mappings are a starting point for human review. This tool gathers technical evidence and
does not certify compliance.

## 🛡️ Security notes

Scanned code is untrusted. It is never executed. Repo text sent to the LLM is wrapped in
`<untrusted>` tags and the model gets no tools. Run with a read-only GitHub token.
Checks never read through symlinks, clones turn symlinks into plain files and skip submodules
and LFS, and scanners and git run without cloud credentials or tokens in their environment.

## 💬 Support

Owner and maintainer: [@bagges](https://github.com/bagges). For questions, bug reports and feature
requests, open an [issue](https://github.com/bagges/vibecheck-agent/issues). For security problems,
follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## ⚠️ Disclaimer

vibecheck is provided "as is", without warranty of any kind. The author is not liable for any
damage, cost or loss that results from using it, including:

- missed findings (false negatives), wrong findings (false positives), or a wrong verdict. A
  verdict of `approved` is not a guarantee that an app is secure, compliant or free of defects.
- AWS, OpenRouter or other cloud costs from deploying or running it, and resources left behind
  after a deploy. You are responsible for your own accounts, budgets and clean-up.
- data sent to an LLM provider, and access granted through tokens or IAM roles that you configure.

It supports human review and does not replace it. It does not certify compliance with any standard.
The binding terms are in the [LICENSE](LICENSE). This is not legal advice.

## 📄 License

vibecheck is licensed under the [Functional Source License, Version 1.1, ALv2 Future License](LICENSE)
(`FSL-1.1-ALv2`). In plain words:

- ✅ You can use, copy, modify and redistribute it for any purpose except a competing one. That
  includes running it inside your own company, on your own repos, and using it for education,
  research or consulting work for others who use it under this license.
- ❌ You cannot offer it, or something substantially similar built from it, to others as a
  commercial product or service (for example a hosted per-scan service).
- ⏳ Each version converts to the Apache License 2.0 two years after it was released.
- ℹ️ This is source-available, not open source in the OSI sense. Some organisations' policies
  treat the two differently.

This summary is not legal advice. The `LICENSE` file is the binding text.

**Third-party tools** keep their own licenses: gitleaks (MIT), trivy (Apache-2.0), semgrep
(LGPL-2.1+, run as a separate program). The semgrep rules that `p/default` downloads are under the
[Semgrep Rules License](https://semgrep.dev/legal/rules-license/): internal business use only, no
making them available to others as a service. If you run vibecheck as a service for third parties,
replace the SEC-003 ruleset with your own rules or another analyzer first.

---

<p align="center"><sub>Built with vibes, verified with scanners. 🫡</sub></p>
