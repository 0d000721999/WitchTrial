---
id: cloud/serverless-ci-cd
title: Serverless, Container Registry & CI/CD Attack Surface
domain: cloud
tags: [serverless, lambda, cloud-functions, azure-functions, ci-cd, github-actions, gitlab, jenkins, terraform, ecr, registry]
triggers: [lambda, serverless, function, ci, cd, pipeline, github, gitlab, jenkins, terraform, registry, image, build, secret]
summary: Exploit serverless functions and CI/CD systems via env vars, source code, OIDC tokens, Terraform state, and registry artifacts to recover flags and cloud credentials.
---
# Serverless, Container Registry & CI/CD Attack Surface

## 1. Serverless Functions (AWS Lambda / GCP Functions / Azure Functions)
- **Env vars**: cloud functions usually expose secrets/flag in environment:
  - AWS Lambda: `env` in function config (`aws lambda get-function-configuration --function-name <f>`), or from inside runtime (`os.environ`).
  - GCP Functions: `gcloud functions describe <f>` / REST `environmentVariables`.
  - Azure Functions: `config/appsettings/list` (ARM) or `IDENTITY_ENDPOINT`/`IDENTITY_HEADER` in env.
- **Source code**: download deployment package and grep:
  - AWS: `aws lambda get-function --function-name <f>` -> `Code.Location` URL -> `curl -o fn.zip` -> `unzip -o fn.zip -d artifacts/fn` -> `rg -i 'flag|secret|token|key'`.
  - GCP: function `sourceArchiveUrl`/GCS bucket or Artifact Registry image.
  - Azure: `WEBSITE_RUN_FROM_PACKAGE`, Kudu `/api/vfs`, or zip deploy URL.
- **Runtime credentials**: inside function, check `AWS_*`, `GOOGLE_APPLICATION_CREDENTIALS`, `IDENTITY_ENDPOINT`, metadata endpoints; use them to enumerate cloud resources (see `cloud/aws-attack`, etc.).
- **Layers/dependencies**: inspect Lambda layers/zip for hardcoded secrets or flag files; check `/var/task`, `/tmp`, `/proc/1/environ`.
- **Invocation abuse**: if you can invoke a function with custom event, try event injection (command injection in handler, path traversal, SSRF) to read files/flag.

## 2. CI/CD Platforms
### GitHub Actions / GitLab CI
- Leaked tokens in env: `GITHUB_TOKEN`, `GH_TOKEN`, `CI_JOB_TOKEN`, `GITLAB_TOKEN`, `ACTIONS_RUNTIME_TOKEN`.
- Check `.github/workflows/*.yml`, `.gitlab-ci.yml` for secrets, `${{ secrets.* }}`, commands, and artifact uploads.
- OIDC: `ACTIONS_ID_TOKEN_REQUEST_URL` + `ACTIONS_ID_TOKEN_REQUEST_TOKEN` -> request OIDC JWT -> exchange for cloud creds (`aws sts assume-role-with-web-identity`, GCP STS, Azure federated credential).
- Git history for leaked secrets: `git log -p | rg -i 'password|secret|token|AKIA|flag'`; check branches/tags.
- Self-hosted runner: inspect `/home/runner/_work`, `/etc/github-runner`, runner `.credentials`, env files; runner often has Docker socket/host access.

### Jenkins
- Unauthenticated `/script` Groovy console, `/manage`, `/computer`, `/credentials`; default creds; build logs (`/job/<j>/<n>/consoleText`) often contain env/secrets/flags.
- Check workspace on agent: `/var/jenkins_home/workspace`, `secrets/`, `credentials.xml` (encrypted but master key in `secrets/master.key` + `hudson.util.Secret`).
- Jenkins script console RCE: `println "id".execute().text` or `def p = ["sh","-c","cat /flag"].execute(); println p.text`.

### Terraform / IaC
- Look for `terraform.tfstate`, `.tfstate.backup`, `terraform.tfvars`, `.terraform/` in repos, S3/GCS buckets, or workspace. State often contains plaintext secrets, resource IDs, and flags.
- `rg -i 'flag|password|secret|access_key' terraform.tfstate`.

## 3. Container Registries & Build Artifacts
- ECR: `aws ecr list-repositories`, `aws ecr list-images --repository-name <r>`, `aws ecr batch-get-image` -> manifest layers -> download blobs via `curl` or `docker pull` (if docker CLI/socket available). Search layers for flag/env.
- GCR/Artifact Registry: `https://gcr.io/v2/<repo>/tags/list` with token; Docker Registry v2 API.
- Docker Hub/public registry: `/v2/<repo>/manifests/latest`, layer blobs (`tar -xzf`), inspect `env`, `CMD`, filesystem.
- Build logs/artifacts: GitHub Actions artifacts, GitLab job artifacts, Jenkins archived artifacts — download and grep.

## 4. Flag Hunting
- Search env, source archives, CI logs, Terraform state, image layers, build caches, and cloud secrets for the challenge's flag format (e.g. `flag{...}` or a custom prefix).
- Check deployment variables (AWS CodeBuild env, Azure DevOps variable groups, GitLab CI/CD variables via API if token allows).
- Use any recovered cloud creds to pivot to `cloud/aws-attack` / `azure-attack` / `gcp-attack`.

## Pitfalls
- Serverless execution time limits (seconds) — exfiltrate env/source via response or outbound callback quickly.
- CI tokens are often short-lived and scoped; use them before expiry and record expiry in `facts.jsonl`.
- Do not trigger destructive pipelines; read logs/artifacts first.
- Log platform, function/pipeline name, token scopes, and flag path in `facts.jsonl`.
