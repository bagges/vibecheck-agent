# vibecheck

Report-only verification of apps (GitHub repos, any language) for security, compliance, privacy,
maintainer ownership and documentation. It changes nothing in the scanned repo.

Facts come from deterministic scanners (gitleaks, trivy, semgrep) and repo/GitHub metadata. An LLM
is optional and only used for judgment calls (README quality, duplicate-application search,
executive summary). LLM judgments never fail a check, they only ask for human review.

## Getting started

Pick one path. Both use the same code and the same checks.

| | A. Run locally with OpenRouter | B. Deploy to AgentCore with Bedrock |
|---|---|---|
| Use it for | Trying it out, scanning from your laptop or CI | A shared service others can call |
| LLM | Any model on OpenRouter | Any Bedrock model you have access to |
| Needs | Python 3.12+, scanners, OpenRouter API key | AWS account, Node.js 20.12+ (no local Docker) |

Scans without an LLM work in both paths. Only DOC-002 (README quality), GOV-001 (existing
applications) and the executive summary need one.

### GitHub access (both paths)

Public repos need nothing. For private repos, use a read-only credential:

- Locally: `gh auth login`, or `export GITHUB_TOKEN=...` (a fine-grained token with read access to
  Contents and Metadata on the repos you scan).
- Without a token, GitHub metadata checks (branch protection, archived) are skipped, and GitHub
  rate limits are low.

### A. Run locally with OpenRouter

**1. Install**

```bash
git clone <this repo> && cd vibecheck-agent
python3.13 -m venv .venv && source .venv/bin/activate     # any Python 3.12 or newer
pip install -e ".[agent]"
```

The scanners are separate programs. A missing scanner makes its check report `error`, so install them:

```bash
brew install gitleaks trivy     # Linux: see the gitleaks and trivy release pages
pip install semgrep
```

**2. Try it without an LLM**

```bash
vibecheck checks                                        # lists all checks and frameworks
vibecheck scan octocat/Hello-World --ref master         # a public repo
vibecheck scan ./path/to/local/app                      # or a local directory
```

The report is printed as Markdown. Add `--out reports/` to write `report.md` and `report.json`.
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

**Good to know**

- OpenRouter sends the README, file names and check findings to OpenRouter and the model vendor. By
  default `model.openrouter_deny_data_collection: true` asks OpenRouter to route only to providers
  that do not retain prompts.
- `allowed_providers` blocks OpenRouter for apps whose `.vibecheck.yaml` declares
  `data_classification: personal` or `confidential`. Such a scan stops with
  `error: provider 'openrouter' is not allowed ...`. Use Bedrock for them, or change the policy
  in your org config if your compliance team agrees.
- Other one-line errors you may see: `no model_id configured` (pass `--model-id` or set
  `VIBECHECK_MODEL_ID`) and `OPENROUTER_API_KEY is not set`.

### B. Deploy to AgentCore with Bedrock

This builds the container in AWS (CodeBuild), so you do not need Docker locally. The project in
`deploy/` is already set up for the AgentCore CLI. It builds the repo's `Dockerfile` (arm64, with git,
gitleaks, trivy and semgrep) and runs `src/vibecheck/entrypoints/agentcore.py`.

**1. Prerequisites**

- AWS credentials for the target account (check with `aws sts get-caller-identity`) and a region
  where AgentCore Runtime is available.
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

Leave `llm_enabled: false` to deploy a scanner-only agent first.

**4. Deploy**

```bash
cd deploy
agentcore deploy --region <region>
```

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

**Good to know**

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
- **Tear down:** `agentcore remove all --yes && agentcore deploy --yes`. This empties
  `deploy/agentcore/agentcore.json`. Restore it afterwards with
  `git checkout deploy/agentcore/agentcore.json`.

## CLI reference

```bash
vibecheck checks                                   # list checks and frameworks
vibecheck scan owner/repo --out reports/
vibecheck scan ./local/dir -c vibecheck.example.yaml
vibecheck scan owner/repo --only-framework gdpr    # per-framework view of one scan
vibecheck scan owner/repo -f soc2                  # enable an extra framework for this run
vibecheck scan owner/repo --fail-on rejected       # exit 1 for CI
```

Verdicts: `approved`, `approved_with_conditions`, `incomplete` (a check errored), `rejected`
(a high/critical check failed). Check statuses: pass, fail, needs_review, not_applicable, waived,
disabled, skipped, error. Exit code 2 means the scan could not run (bad config, missing key,
provider not allowed).

## Configuration

Layers, later wins: defaults, org config (`vibecheck.example.yaml`), repo `.vibecheck.yaml`
(`.vibecheck.example.yaml`), CLI flags.

- A check runs if it maps to an active framework (or is locked, or has no mapping).
- `auto_frameworks` switches frameworks on by the app's declared `data_classification`.
- Repo configs can add frameworks and waive checks. A waiver needs `reason`, `approved_by` and a
  future `expires`, otherwise it is ignored with a warning. Waivers appear in the report.
- The org config can `lock` checks and frameworks so repos cannot disable them.
- Repo config has no `model` section. Provider and model are chosen by org config only.
- With `--ref`, `.vibecheck.yaml` is read from the default branch so a branch cannot waive its own findings.

## Model providers

| Provider | How | Credentials |
|---|---|---|
| `bedrock` | Strands `BedrockModel` | AWS credentials / IAM role, `region` in config |
| `openrouter` | Strands `OpenAIModel` against `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` |

`allowed_providers` in the org config restricts which providers may see code of apps with a given
data classification (default: `personal` and `confidential` only via Bedrock). The provider and
model are recorded in each report. Add a provider in `models/factory.py` and `ModelConfig`.

## Checks beyond scanners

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

## Add a check

1. Add `src/vibecheck/policies/checks/xyz-001.yaml` (id, category, severity, `implementation`, `mappings`).
2. Implement a function decorated with `@register("<implementation>")` in `src/vibecheck/checks/`
   that returns an `Outcome`.
3. `pip install -e ".[dev]" && pytest`.

Framework mappings are a starting point for human review. This tool gathers technical evidence and
does not certify compliance.

## Security notes

Scanned code is untrusted. It is never executed. Repo text sent to the LLM is wrapped in
`<untrusted>` tags and the model gets no tools. Run with a read-only GitHub token.
