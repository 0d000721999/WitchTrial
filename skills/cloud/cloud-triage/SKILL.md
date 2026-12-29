---
id: cloud/cloud-triage
title: Cloud Attack Surface Triage
domain: cloud
tags: [cloud, triage, aws, azure, gcp, metadata, imds, kubernetes, serverless, container, credentials]
triggers: [cloud, aws, azure, gcp, metadata, imds, 169.254.169.254, iam, s3, bucket, k8s, kubernetes, serverless, lambda]
summary: First-step triage for cloud challenges: locate credentials/metadata, identify provider, enumerate reachable services, and route to the provider skill.
---
# Cloud Attack Surface Triage

## 1. Detect the Cloud Context
- Challenge description/targets mention AWS/Azure/GCP, buckets, IAM, Kubernetes, serverless, metadata, or cloud-native service names.
- Look for cloud indicators on the host (after web RCE, SSH, or inside a container):
```bash
env | rg -i 'AWS_|AZURE_|GOOGLE_|GCP_|KUBE|KUBERNETES|IDENTITY|TOKEN|SECRET'
ls -la ~/.aws ~/.azure ~/.config/gcloud /var/run/secrets/kubernetes.io/serviceaccount 2>/dev/null
ls -la /var/run/docker.sock /run/containerd/containerd.sock /.dockerenv 2>/dev/null
cat /proc/1/environ | tr '\0' '\n' | sort
```
- Check DNS/network hints: `cat /etc/resolv.conf`, `ip route`, hostnames ending `.internal`, `.svc.cluster.local`, `.amazonaws.com`, `.azurewebsites.net`, `.googleapis.com`.

## 2. Probe Metadata Endpoints (if SSRF or local shell)
```bash
curl -s -m 2 http://169.254.169.254/latest/meta-data/            # AWS
curl -s -m 2 -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token  # GCP
curl -s -m 2 -H 'Metadata: true' 'http://169.254.169.254/metadata/instance?api-version=2021-02-01'  # Azure
curl -s -m 2 http://100.100.100.200/latest/meta-data/            # Alibaba
```
- AWS IMDSv2 requires PUT token; see `cloud/metadata-ssrf-chains` for header/method tricks and bypasses.
- If metadata works, immediately save credentials/tokens to `facts.jsonl` (do not print full secrets into handoff memos).

## 3. Identify Provider & Route
| Evidence | Provider | Skill |
| :--- | :--- | :--- |
| `AWS_*` env, IMDS, `amazonaws.com`, S3 | AWS | `cloud/aws-attack` |
| `AZURE_*`, `IDENTITY_ENDPOINT`, `management.azure.com` | Azure | `cloud/azure-attack` |
| `GOOGLE_*`, `metadata.google.internal`, `storage.googleapis.com` | GCP | `cloud/gcp-attack` |
| `KUBERNETES_SERVICE_HOST`, SA token, `.svc.cluster.local` | Kubernetes | `cloud/kubernetes-attack` |
| Lambda/Cloud Functions/Azure Functions/CI files | Serverless/CI | `cloud/serverless-ci-cd` |
| SSRF parameter + cloud host | SSRF chain | `cloud/metadata-ssrf-chains` |
| Docker socket / privileged container | Container | `intranet/container-escape` |

## 4. First 5 Actions in Order
1. Harvest credentials from env/files/metadata; decode JWT/token claims to get identity (account/role/SA, expiry, scopes).
2. Enumerate accessible resources with read-only APIs (identity, projects/subscriptions, buckets, secrets, functions, instances, k8s namespaces/pods).
3. Search secrets/configs/source/buckets for flags and higher-privilege credentials.
4. Check for privilege escalation permissions (IAM write/PassRole, Key Vault/Secret Manager read, pod create, SA token creation).
5. If no creds/metadata: look for SSRF, exposed dashboard/API, leaked CI tokens, or pivot to another container/pod with broader identity.

## 5. Flag Locations Checklist
- Secrets Manager / Key Vault / Secret Manager / K8s Secrets.
- Object storage (S3/GCS/Blob) files and bucket policies.
- Function env vars/source code, VM user-data/startup scripts, container image layers.
- CI/CD variables, Terraform state, build logs, deployment configs.
- Metadata user-data and instance identity documents.

## Pitfalls
- Cloud tokens are short-lived; note expiry and re-fetch as needed.
- Metadata endpoints differ by provider and require specific headers/methods.
- Don't assume the same provider across all containers/hosts — check each one.
- Record provider, identity, credential source, and resource names in `facts.jsonl`; avoid duplicating secret values in handoff.
