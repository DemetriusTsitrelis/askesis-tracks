# Askesis — Candidate Future Certification Tracks

Tracks currently shipped in Askesis: **SAP-C03**, **SCS-C03**, **AIP-C01**, **CKS**, **ICA**, and **CCAR-F**.

Below is the prioritized backlog of current IT, cloud, DevOps, security, and AI certifications that fit Askesis's hands-on, verifiable lab architecture.

---

## 1. AI Engineering & Agentic Architecture

| Track | Vendor / Exam | Blueprint Summary | Runtime Fit | Cost Model |
| --- | --- | --- | --- | --- |
| **CCAR-P** | Anthropic — Claude Certified Architect – Professional | 7 domains (Dec 2026 guide): deployment surfaces, retrieval, integration (21%), evaluation, governance & compliance | Local `container-compose` + optional Anthropic/Bedrock API | `$0` local mock or API/Bedrock |
| **LCAE** | LangChain — Certified Agent Engineer | 4 domains (25% each): Building, Testing (Evals), Deploying (Agent Server), Monitoring (LangSmith) | Local `container-compose` (Python + LangChain/LangGraph + local trace/eval harness) + optional LangSmith | `$0` local or free LangSmith tier |
| **MLA-C01** | AWS — Machine Learning Engineer – Associate | Data prep, model dev, deployment, orchestration & monitoring (SageMaker, Bedrock, Glue) | AWS Container (shares Module 0) | AWS Sandbox + `$50` budget |
| **AIF-C01** | AWS — Certified AI Practitioner | Foundational AI/ML, GenAI, Bedrock, responsible AI & governance | AWS Container (shares Module 0) | AWS Sandbox + `$50` budget |

---

## 2. AI Security (Defensive)

| Track | Vendor / Exam | Blueprint Summary | Runtime Fit | Cost Model |
| --- | --- | --- | --- | --- |
| **SecAI+ (`CY0-001`)** | CompTIA — SecAI+ (V1, launched Feb 2026) | Securing AI systems/data/models, defending against adversarial & GenAI threats, DevSecOps AI pipelines, AI GRC | Local `container-compose` (guardrails, prompt-injection defense, MCP/tool policy checks, model/artifact scanning) | `$0` local |
| **GAIPS** | GIAC / SANS (SEC545) — AI Platform Security | Hands-on CyberLive securing GenAI apps, agentic systems, RAG pipelines, MLOps, API security | Local `container-compose` (RAG ACL enforcement, guardrail evals, container/API hardening) | `$0` local |
| **AAISM** | ISACA — AI Security Management | AI security governance, risk, compliance & program management | Best as Exam Drills + Decision Matrices | `$0` local |

---

## 3. Defensive Security & Blue Team Operations

| Track | Vendor / Exam | Blueprint Summary | Runtime Fit | Cost Model |
| --- | --- | --- | --- | --- |
| **CompTIA CySA+ (`CS0-003`)** | CompTIA — Cybersecurity Analyst | Threat & vulnerability management, SOC operations, log/packet triage, incident response | Local `container-compose` (`tshark`/PCAPs, YARA, Sigma, OpenSSL/PKI, Trivy, log forensics) | `$0` local |
| **BTL1 / CCD** | Security Blue Team / CyberDefenders | Practical SOC defense: phishing analysis, SIEM/log forensics, network traffic analysis, incident response | Local `container-compose` (Suricata/Zeek, `tshark`, Wazuh/OpenSearch or jq log triage) | `$0` local |
| **GCIH / GCIA** | GIAC — Incident Handler / Intrusion Analyst | Incident handling lifecycle, packet/flow analysis, detection engineering | Local `container-compose` (PCAPs, Zeek/Suricata, Linux auditd forensics) | `$0` local |
| **CompTIA Security+ (`SY0-701`)** | CompTIA — Security+ | Practical cryptography/PKI, network hardening, IAM, vulnerability scanning, log analysis | Local `container-compose` (`openssl`, `nftables`/firewall rules, SSH/TLS hardening) | `$0` local |

---

## 4. CI/CD, GitOps, Packaging & Platform Tooling

| Track | Vendor / Exam | Blueprint Summary | Runtime Fit | Cost Model |
| --- | --- | --- | --- | --- |
| **GitHub Actions (`GH-200`)** | GitHub — Certified GitHub Actions | Workflows, runners, caching, artifacts, reusable workflows, OIDC, security hardening | Local `container-compose` (Gitea/act or workflow schema/actionlint + local runner simulation) | `$0` local |
| **GitHub Advanced Security (`GH-500`)** | GitHub — Certified Advanced Security | CodeQL, secret scanning, Dependabot, supply-chain security, SARIF triage | Local `container-compose` (CodeQL CLI / gitleaks / Trivy / SBOM / SARIF verification) | `$0` local |
| **GitLab Certified CI/CD & DevSecOps** | GitLab — Certified CI/CD Associate / Security Specialist | `.gitlab-ci.yml` pipelines, DAGs, artifacts, caching, SAST/dependency/container scanning, runners | Local `container-compose` (GitLab Runner local exec + lint/SAST/SBOM tools) | `$0` local |
| **Helm & Kubernetes Packaging** | CNCF / Kubernetes Ecosystem (pairs with CKA/CKAD) | Chart authoring, Go templating, values overlays, hooks, library charts, OCI registries, `helm test` & rollbacks | Local `container-compose` (`k3s` + `helm` + local OCI registry) | `$0` local |
| **CGOA** | CNCF — Certified GitOps Associate | Declarative desired state, reconciliation loops, drift detection, rollbacks, App-of-Apps | Local `container-compose` (`k3s` + Argo CD + local Git server) | `$0` local |
| **Terraform Associate (`003`/`004`)** | HashiCorp — Terraform Associate | HCL, state & locking, modules, workspaces, `import`, drift, policy checks | Local `container-compose` (Terraform/OpenTofu + Docker/LocalStack or AWS Sandbox) | `$0` local (or AWS Sandbox) |

---

## 5. CNCF / Cloud-Native & Linux Tracks

| Track | Vendor / Exam | Blueprint Summary | Runtime Fit | Cost Model |
| --- | --- | --- | --- | --- |
| **CKA** | CNCF — Certified Kubernetes Administrator | Cluster architecture, scheduling, networking/Gateway API, storage, troubleshooting | Local `container-compose` (`k3s` + `kubectl` + `helm`) | `$0` local |
| **CKAD** | CNCF — Certified Kubernetes Application Developer | Pod design, multi-container patterns, ConfigMaps/Secrets, probes, Ingress/Gateway, Helm/Kustomize | Local `container-compose` (`k3s` + `kubectl` + `helm`) | `$0` local |
| **CCA** | CNCF — Cilium Certified Associate | eBPF dataplane, CiliumNetworkPolicy, L7/DNS policies, Hubble observability | Local `container-compose` (`k3s` + Cilium/Hubble) | `$0` local |
| **PCA** | CNCF — Prometheus Certified Associate | PromQL, instrumentation, scrape configs, recording & alerting rules, Alertmanager | Local `container-compose` (Prometheus + Alertmanager + exporters) | `$0` local |
| **OTCA** | CNCF — OpenTelemetry Certified Associate | OTel Collector pipelines, traces/metrics/logs, context propagation, sampling | Local `container-compose` (OTel Collector + Jaeger + Prometheus + sample app) | `$0` local |
| **RHCSA / LFCS** | Red Hat / Linux Foundation | Essential Linux administration, users/ACLs, storage, systemd, firewalling, containers | Local `container-compose` (Linux admin container workbench) | `$0` local |

---

## 6. Additional Cloud Provider Tracks

| Track | Vendor / Exam | Blueprint Summary | Runtime Fit | Cost Model |
| --- | --- | --- | --- | --- |
| **DOP-C02** | AWS — DevOps Engineer – Professional | SDLC automation, CloudFormation/CDK, SSM, EventBridge, CloudWatch, resilient deployments | AWS Container (shares Module 0) | AWS Sandbox + `$50` budget |
| **DEA-C01** | AWS — Data Engineer – Associate | S3 data lakes, Glue, Athena, Kinesis, Redshift Serverless, Lake Formation | AWS Container (shares Module 0) | AWS Sandbox + `$50` budget |
| **AZ-500 / AZ-305 / AI-102** | Microsoft Azure — Security / Architect / AI Engineer | Azure IAM/Entra, Defender, Key Vault, networking, Azure AI Foundry | Requires new Azure CLI container provider | Azure Sandbox |
| **GCP PCSE / PCA / PMLE** | Google Cloud — Security / Architect / ML Engineer | IAM, VPC Service Controls, KMS, GKE, Vertex AI | Requires new `gcloud` container provider | GCP Sandbox |
