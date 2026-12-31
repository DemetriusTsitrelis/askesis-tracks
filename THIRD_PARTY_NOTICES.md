# Third-Party Software Notices & Attribution

Askesis track packs reference third-party open-source container images (pulled directly by your local Docker/Podman runtime from upstream registries) and bundle open-source CLI utilities inside custom workbench images published to `ghcr.io/demetriustsitrelis/askesis-tracks/*`.

Each third-party component remains subject to its own upstream license and terms of use.

## 1. Third-Party Container Images (Pulled Directly from Upstream Registries)

These images are referenced by digest in `tracks/*/stack/compose.yaml` and pulled directly by the user's container engine (not redistributed by `askesis-tracks`):

| Component | Image / Upstream | License | Used In |
| --- | --- | --- | --- |
| **Floci** (Local AWS Emulator) | `hectorvent/floci` — [floci-io/floci](https://github.com/floci-io/floci) | MIT | `terraform-004` |
| **k3s** (Lightweight Kubernetes) | `rancher/k3s` — [k3s-io/k3s](https://github.com/k3s-io/k3s) | Apache-2.0 | `cks`, `helm-k8s`, `ica` |
| **GitLab CE** | `gitlab/gitlab-ce` — [gitlab.com/gitlab-org/gitlab-foss](https://gitlab.com/gitlab-org/gitlab-foss) | MIT | `gitlab-cicd` |
| **Distribution Registry** | `registry:2` — [distribution/distribution](https://github.com/distribution/distribution) | Apache-2.0 | `helm-k8s` |
| **NGINX** | `nginx` — [nginx.org](https://nginx.org/) | BSD-2-Clause | `cks`, `helm-k8s`, `ica` |
| **BusyBox** | `busybox` — [busybox.net](https://busybox.net/) | GPL-2.0-only | `cks`, `helm-k8s` |

## 2. CLI Tools Bundled in Custom Workbench Images (`ghcr.io/demetriustsitrelis/askesis-tracks/*`)

| Component | Upstream | License | Notes |
| --- | --- | --- | --- |
| **AWS CLI v2** | [aws/aws-cli](https://github.com/aws/aws-cli) | Apache-2.0 | Bundled in `aws-workbench` |
| **Azure CLI** | [Azure/azure-cli](https://github.com/Azure/azure-cli) | MIT | Bundled in `azure-workbench` |
| **Google Cloud CLI** | [cloud.google.com/sdk](https://cloud.google.com/sdk) | Apache-2.0 (with Google Cloud terms) | Bundled in `gcp-workbench` |
| **Terraform CLI** | [hashicorp/terraform](https://github.com/hashicorp/terraform) | BSL-1.1 | Bundled in `terraform-004-workbench` (subject to HashiCorp BSL-1.1 terms; personal/educational study use) |
| **kubectl** | [kubernetes/kubernetes](https://github.com/kubernetes/kubernetes) | Apache-2.0 | Bundled in `cks`, `helm-k8s`, `ica` |
| **Helm** | [helm/helm](https://github.com/helm/helm) | Apache-2.0 | Bundled in `helm-k8s` |
| **Istio (`istioctl`)** | [istio/istio](https://github.com/istio/istio) | Apache-2.0 | Bundled in `ica` |
| **Trivy** | [aquasecurity/trivy](https://github.com/aquasecurity/trivy) | Apache-2.0 | Bundled in `cks` |
| **cosign** | [sigstore/cosign](https://github.com/sigstore/cosign) | Apache-2.0 | Bundled in `cks` |
| **GitLab Runner** | [gitlab.com/gitlab-org/gitlab-runner](https://gitlab.com/gitlab-org/gitlab-runner) | MIT | Bundled in `gitlab-cicd-runner` |
| **Debian / Python / Node.js / jq / curl / git** | Upstream OS & language distributions | Various OSI licenses | Standard base packages in workbench images |

## 3. Trademarks & Non-Affiliation

Askesis and `askesis-tracks` are independent, community study tools and are **not** affiliated with, sponsored by, or endorsed by Amazon Web Services (AWS), HashiCorp/IBM, Anthropic, CompTIA, GitLab, LangChain, the Cloud Native Computing Foundation (CNCF / Kubernetes / Istio / Helm), or Floci. All product names, exam codes, and trademarks belong to their respective owners.
