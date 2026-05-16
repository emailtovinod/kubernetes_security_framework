# Kubernetes Security Reference Architecture
## Enterprise Repeatable Reference Model — CTO Organization

> **Author context:** Senior Cloud Native Architect & Kubernetes Platform Consultant  
> **Audience:** CTO Organization, Platform Engineering, Security Architecture  
> **Scope:** Enterprise Kubernetes (VKS / TKGm / EKS / AKS / GKE) in regulated environments  
> **Regulatory alignment:** PCI-DSS · DORA · ISO 27001 · SOC 2

---

## Table of Contents

1. [Framework Overview — The 9-Domain Model](#1-framework-overview)
2. [P8 — Platform & Cluster Hardening (Foundation Layer)](#2-p8--platform--cluster-hardening)
3. [P3 — Network Security](#3-p3--network-security)
4. [P1 — Identity & Access Control](#4-p1--identity--access-control)
5. [P5 — Secrets Management](#5-p5--secrets-management)
6. [P4 — Runtime Security](#6-p4--runtime-security)
7. [P2 — Supply Chain Security](#7-p2--supply-chain-security)
8. [Maturity Model & Implementation Roadmap](#8-maturity-model--implementation-roadmap)

---

## 1. Framework Overview

### The 9-Domain Repeatable Reference Model

The framework organises Kubernetes security into nine distinct domains. Eight are technical pillars (P1–P8). The ninth (P9) is the governance envelope that wraps every other domain. No pillar operates independently — they form a layered, mutually reinforcing defence posture.

```
┌─────────────────────────────────────────────────────────────────────┐
│  P9 — Governance & Compliance Policy Framework                       │
│  Policy as Code · CIS · PCI-DSS · DORA · ISO 27001 · SOC 2          │
│                                                                       │
│  ┌──────────────────┐ ┌──────────────────┐ ┌──────────────────┐     │
│  │  P1              │ │  P2              │ │  P3              │     │
│  │  Identity &      │ │  Supply Chain    │ │  Network         │     │
│  │  Access Control  │ │  Security        │ │  Security        │     │
│  └──────────────────┘ └──────────────────┘ └──────────────────┘     │
│                                                                       │
│  ┌──────────────────┐ ┌──────────────────┐ ┌──────────────────┐     │
│  │  P4              │ │  P5              │ │  P6              │     │
│  │  Runtime         │ │  Secrets         │ │  Data            │     │
│  │  Security        │ │  Management      │ │  Protection      │     │
│  └──────────────────┘ └──────────────────┘ └──────────────────┘     │
│                                                                       │
│  ┌────────────────────────────────────────────────────────────────┐  │
│  │  P7 — Security Observability & Threat Detection                │  │
│  │  Audit Logs · SIEM · Anomaly Detection · Incident Response     │  │
│  └────────────────────────────────────────────────────────────────┘  │
│                                                                       │
│  ┌────────────────────────────────────────────────────────────────┐  │
│  │  P8 — Platform & Cluster Hardening — Foundation Layer          │  │
│  │  CIS · API Server · etcd · Node OS · Control Plane · PKI       │  │
│  └────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
```

### Domain Summary

| Pillar | Domain | Primary Controls | Color in Ref Arch |
|--------|--------|-----------------|-------------------|
| P1 | Identity & Access Control | RBAC · OIDC · Workload Identity · JIT | Purple |
| P2 | Supply Chain Security | Image signing · Admission · SBOM · Scanning | Amber |
| P3 | Network Security | NetworkPolicy · CNI · Service Mesh · mTLS | Blue |
| P4 | Runtime Security | PSS · Seccomp · AppArmor · Falco · eBPF | Coral |
| P5 | Secrets Management | Vault · ESO · CSI · Rotation · KMS | Teal |
| P6 | Data Protection | etcd encryption · TLS · Storage · PKI | Green |
| P7 | Observability & Detection | Audit logs · SIEM · Dashboards · IR | Blue |
| P8 | Platform Hardening | CIS · API Server · etcd · Node OS | Gray |
| P9 | Governance & Compliance | Policy as Code · Regulatory mapping | Purple (outer) |

### How to Use This Framework

For a CTO organisation, the value is not in having all eight pillars at 100% — it is in having a **maturity baseline per pillar** and a **target state per quarter**. Each pillar maps to:

1. A set of platform capabilities (what must be deployed)
2. A policy control set (what OPA/Kyverno enforces)
3. A compliance mapping (which regulatory requirements it satisfies)
4. A maturity indicator: **Initial → Defined → Managed → Optimising**

---

## 2. P8 — Platform & Cluster Hardening

> **Pillar colour:** Gray | **Position:** Foundation layer (all other pillars depend on this)

### Governing principle

Platform & Cluster Hardening is the immovable baseline. Every other security control in the reference architecture runs on top of the kernel, OS, and control plane. If these are not hardened, every layer above is compromised by definition. The CIS Kubernetes Benchmark is the minimum bar — not an aspiration.

### Sub-domain map

| Sub-domain | Key controls |
|-----------|-------------|
| P8.1 CIS Benchmark | kube-bench · CIS L1/L2 · Automated scan pipeline · Drift detection |
| P8.2 API Server Security | Anonymous auth off · Audit logging · Admission plugins · RBAC only |
| P8.3 etcd Hardening | Mutual TLS · Encryption at rest (KMS) · Peer TLS · Firewall |
| P8.4 Node OS Hardening | Bottlerocket / Flatcar · SELinux · AppArmor · Read-only root |
| P8.5 Control Plane Isolation | Dedicated masters · Taints · NetworkPolicy · No co-location |
| P8.6 Certificate Lifecycle | cert-manager · Root/Intermediate/Leaf PKI · Auto-renew · Alerting |
| P8.7 Upgrade Governance | N-2 window · CVE SLA · Blue-green upgrade · CIS re-validation |

---

### P8.1 — CIS Benchmark Hardening

`kube-bench` (Aqua Security) is the automation tool for running CIS Kubernetes Benchmark scans. Deploy it as part of the cluster provisioning pipeline and as a scheduled weekly job post-deployment.

**Level 1** covers configurations applicable without operational risk — anonymous authentication disabled, insecure ports closed, audit logging enabled. Every cluster must pass L1 before receiving workload.

**Level 2** covers more opinionated controls — `AlwaysPullImages` admission plugin, Pod Security Standards enforcement, network policy requirement. Target state for regulated workloads.

**Three mandatory pipeline hooks:**
- Pre-provision scan: blocks cluster creation on L1 failures
- Post-provision scan: reports L2 gaps as tracked issues
- Weekly drift-detection: alerts on configuration regression

---

### P8.2 — API Server Security

The `kube-apiserver` is the most sensitive process in the cluster. Hardening is flag-by-flag and non-negotiable.

**Mandatory flags:**

```bash
--anonymous-auth=false
--insecure-port=0
--audit-log-path=/var/log/kubernetes/audit.log
--audit-log-maxage=30
--audit-log-maxbackup=10
--audit-log-maxsize=100
--audit-policy-file=/etc/kubernetes/audit-policy.yaml
--enable-admission-plugins=NamespaceLifecycle,LimitRanger,ServiceAccount,\
  DefaultStorageClass,ResourceQuota,NodeRestriction,PodSecurity
--encryption-provider-config=/etc/kubernetes/encryption-config.yaml
--tls-min-version=VersionTLS12
--tls-cipher-suites=TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,...
```

**RBAC posture rule:** No `ClusterRole` with `verbs: ["*"]` outside system namespaces. Every exception is a tracked, time-bounded deviation with a named approver. The `system:masters` group is reserved for emergency break-glass access only, with session recording.

---

### P8.3 — etcd Hardening

etcd holds every Secret, credential, and ConfigMap in the cluster. Its attack surface is small but the blast radius of a compromise is total.

**Four non-negotiables:**

**1. Mutual TLS** — etcd requires client certificates for all connections.
```bash
--client-cert-auth=true
--peer-client-cert-auth=true
--cert-file=/etc/etcd/server.crt
--key-file=/etc/etcd/server.key
--trusted-ca-file=/etc/etcd/ca.crt
```

**2. Encryption at rest** — the `--encryption-provider-config` on the API server must reference a KMS provider. Unencrypted Secrets in etcd is a critical finding.

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
- resources: [secrets, configmaps]
  providers:
  - kms:
      apiVersion: v2
      name: vault-transit
      endpoint: unix:///var/run/kmsplugin/socket.sock
      timeout: 3s
  - identity: {}   # Remove after all secrets re-encrypted
```

**3. Network firewall** — etcd ports (2379 client, 2380 peers) accessible only from API server nodes and control plane peers. Enforced at OS firewall level.

**4. Backup encryption** — etcd snapshots must be encrypted at rest in the backup destination. Many teams harden the live cluster and forget the backup — the backup is often the easiest exfiltration path.

---

### P8.4 — Node OS Hardening

**Recommended OS choices (in priority order for regulated environments):**

| OS | Immutable | SELinux/AppArmor | Package mgr | Auto-update | Best for |
|----|-----------|-----------------|-------------|-------------|---------|
| Bottlerocket | Yes | SELinux enforced | None | Via API | EKS, VKS |
| Flatcar Container Linux | Yes | Optional | None | auto | General |
| Hardened Ubuntu | No | AppArmor on | APT (restricted) | unattended-upgrades | Legacy |

**Kubelet hardening flags (mandatory):**

```bash
--anonymous-auth=false
--authorization-mode=Webhook
--protect-kernel-defaults=true
--read-only-port=0
--rotate-certificates=true
--streaming-connection-idle-timeout=5m
--make-iptables-util-chains=false
```

**Kernel parameters (`sysctl`):**

```bash
net.ipv4.conf.all.send_redirects=0
net.ipv4.conf.default.send_redirects=0
net.ipv4.ip_forward=1                  # Required for Kubernetes
kernel.dmesg_restrict=1
kernel.kptr_restrict=2
net.ipv4.conf.all.accept_source_route=0
fs.protected_hardlinks=1
fs.protected_symlinks=1
```

---

### P8.5 — Control Plane Isolation

Control plane nodes must not run workloads. This is an architectural constraint enforced through taints, not policy.

```yaml
# Applied to all master nodes at provisioning
kubectl taint nodes master-1 node-role.kubernetes.io/control-plane:NoSchedule
kubectl taint nodes master-1 node-role.kubernetes.io/master:NoSchedule
```

**Control plane network isolation (Calico GlobalNetworkPolicy example):**

```yaml
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: protect-kube-system
spec:
  selector: projectcalico.org/namespace == 'kube-system'
  ingress:
  - action: Allow
    source:
      selector: has(node-role.kubernetes.io/control-plane)
  - action: Deny
```

**Etcd on dedicated nodes** — for high-security environments, run a 3-node dedicated etcd cluster separate from the API server nodes. This further limits blast radius if an API server node is compromised.

---

### P8.6 — Certificate Lifecycle

**Three-tier PKI hierarchy:**

```
Root CA (offline, HSM-backed, 10yr validity)
    └── Intermediate CA (cluster-scoped, 1-2yr, Vault PKI or cert-manager)
            └── Leaf certificates (workload, 90 days, auto-renewed)
```

**cert-manager configuration for Vault PKI:**

```yaml
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: vault-issuer
spec:
  vault:
    server: https://vault.vault.svc.cluster.local:8200
    path: pki/sign/kubernetes-role
    auth:
      kubernetes:
        role: cert-manager
        mountPath: /v1/auth/kubernetes
        secretRef:
          name: cert-manager-vault-token
          key: token
```

**Expiry alert thresholds (Prometheus):**

```yaml
- alert: CertificateExpiryWarning
  expr: certmanager_certificate_expiration_timestamp_seconds - time() < 30 * 24 * 3600
  labels:
    severity: warning

- alert: CertificateExpiryCritical
  expr: certmanager_certificate_expiration_timestamp_seconds - time() < 7 * 24 * 3600
  labels:
    severity: critical
```

Certificate expiry is the most common, most preventable, and most embarrassing production outage in enterprise Kubernetes. Monitor it.

---

### P8.7 — Upgrade & Patch Governance

**CVE patch SLA targets (non-negotiable for regulated environments):**

| Severity | CVSS Range | Container Image SLA | Node OS SLA | K8s Component SLA |
|----------|-----------|--------------------|-----------|--------------------|
| Critical | ≥ 9.0 | 24 hours | 24 hours | Emergency patch |
| High | 7.0–8.9 | 72 hours | 72 hours | 72 hours |
| Medium | 4.0–6.9 | 14 days | 14 days | Next maintenance |
| Low | < 4.0 | Next sprint | Next maintenance | Next minor version |

**Blue-green cluster upgrade sequence (enterprise/regulated):**

```
1.  Provision new cluster at target Kubernetes version
2.  Apply full security baseline (CIS, PSS, admission policies)
3.  Validate baseline with kube-bench (must pass L1)
4.  Migrate non-production workloads via GitOps (ArgoCD)
5.  Run integration tests on new cluster
6.  Validate cert-manager, Vault, Falco, Tetragon all operational
7.  Parallel traffic validation window (canary)
8.  Migrate production workloads namespace-by-namespace
9.  Run full CIS re-scan on production cluster
10. Decommission old cluster (retain etcd backup for 90 days)
```

**In-place rolling upgrade sequence (acceptable for non-critical clusters):**

```
Pre-upgrade → Control plane upgrade (one node at a time) →
Worker node drain/cordon/upgrade/uncordon →
Post-upgrade CIS scan → Admission webhook compat check →
Application smoke tests → Rollback gate
```

---

## 3. P3 — Network Security

> **Pillar colour:** Blue | **Defense-in-depth model:** Perimeter → Segmentation → Service Mesh → Workload

### Governing principle: zero-trust from day one

No pod has implicit right to communicate with any other pod. No service with a valid ServiceAccount has implicit right to call another service's API. A request that passes TLS validation at the ingress still needs to prove identity at the service-to-service layer. Every connection is authenticated, authorised, and encrypted — or it is denied.

### Defense-in-depth model

```
External request
       ↓
┌─────────────────────────────────────────────┐
│  Layer 1: Perimeter & Ingress/Egress        │  L7 filtering
│  Ingress controller · WAF · TLS · API GW    │
└─────────────────────────────────────────────┘
       ↓
  ┌─────────────────────────────────────────┐
  │  Layer 2: Network Segmentation          │  L3/L4 policy
  │  NetworkPolicy · CNI · Namespace iso.   │
  └─────────────────────────────────────────┘
       ↓
    ┌───────────────────────────────────────┐
    │  Layer 3: Service Identity — mTLS     │  mTLS identity
    │  Istio · SPIFFE/SPIRE · AuthzPolicy   │
    └───────────────────────────────────────┘
       ↓
       ┌──────────────────────────┐
       │  Workloads               │
       └──────────────────────────┘

Each layer narrows the attack surface inward.
A breach at any single layer still faces the next.
```

---

### P3.1 — NetworkPolicy: Default-deny architecture

NetworkPolicy is the primitive. Most enterprise clusters get this wrong — they have no NetworkPolicies, meaning every pod can reach every other pod by default.

**Mandatory baseline policies applied at namespace creation:**

```yaml
# deny all ingress
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-ingress
spec:
  podSelector: {}
  policyTypes: [Ingress]
---
# deny all egress
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-egress
spec:
  podSelector: {}
  policyTypes: [Egress]
```

**Cross-namespace traffic requires explicit bi-directional policy:**

```yaml
# In source namespace: permit egress to target
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-egress-to-payments
  namespace: checkout
spec:
  podSelector:
    matchLabels:
      app: checkout-api
  policyTypes: [Egress]
  egress:
  - to:
    - namespaceSelector:
        matchLabels:
          team: payments
      podSelector:
        matchLabels:
          app: payment-api
    ports:
    - protocol: TCP
      port: 8080
```

---

### P3.2 — CNI Selection

**CNI capability matrix:**

| Capability | Cilium | Calico | Antrea |
|-----------|--------|--------|--------|
| Dataplane | eBPF | iptables / eBPF | OVS |
| L7 policies (HTTP/DNS) | Yes | Partial | No |
| DNS-aware egress (`toFQDNs`) | Yes | Yes (`NetworkSet`) | No |
| BGP routing | Yes | Yes (native) | No |
| Service mesh integration | Cilium Mesh | Calico Mesh | Antrea Mesh |
| vSphere / NSX integration | Via adapter | Via adapter | Native (preferred) |
| Multi-cluster policy | Cluster Mesh | Federation | Yes |
| Built-in observability | Hubble | Flow logs | Flow Exporter |

**Selection guide:**
- **VKS / TKGm on VCF:** Antrea (native NSX integration) + Cilium overlay for L7 policy and Hubble observability
- **EKS:** Cilium (eBPF performance, `toFQDNs` for external SaaS)
- **On-premises with BGP routing:** Calico with BGP peering
- **Multi-tenant regulated clusters:** Cilium (MCS isolation, Hubble audit trail)

**Cilium DNS-aware egress policy:**

```yaml
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: allow-stripe-api
  namespace: payments
spec:
  endpointSelector:
    matchLabels:
      app: payment-processor
  egress:
  - toFQDNs:
    - matchName: "api.stripe.com"
    toPorts:
    - ports:
      - port: "443"
        protocol: TCP
```

---

### P3.3 — Ingress Architecture

**Ingress controller comparison:**

| Controller | Protocol support | Config model | Best for |
|-----------|-----------------|-------------|---------|
| Nginx Ingress | HTTP/1.1, HTTP/2, gRPC (config) | Annotations | Mature workloads, wide familiarity |
| Contour (Envoy) | HTTP/2, gRPC, WebSocket native | HTTPProxy CRD | Greenfield, Gateway API |
| Gateway API | HTTP/2, gRPC, TCP, TLS | HTTPRoute, GRPCRoute | Standard-track, multi-team |
| Traefik | HTTP/1.1, HTTP/2, gRPC | Middleware CRD | Dynamic discovery |

**Gateway API (recommended for greenfield):**

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: payment-api
  namespace: payments
spec:
  parentRefs:
  - name: platform-gateway
    namespace: gateway-infra
  hostnames: ["payments.internal.bank.com"]
  rules:
  - matches:
    - path:
        type: PathPrefix
        value: /api/v1/
    backendRefs:
    - name: payment-api-svc
      port: 8080
```

**TLS termination model:** External TLS terminated at ingress → traffic re-encrypted with mTLS to pods. No plaintext anywhere in the path.

---

### P3.4 — Service Mesh: Istio Reference Implementation

**Cluster-wide mTLS enforcement (single resource):**

```yaml
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  mtls:
    mode: STRICT
```

This single resource, applied to the root namespace, enforces mTLS across the entire mesh. Any pod that cannot present a valid certificate cannot communicate with any other pod.

**Fine-grained service authorisation:**

```yaml
apiVersion: security.istio.io/v1beta1
kind: AuthorizationPolicy
metadata:
  name: payment-api-policy
  namespace: payments
spec:
  selector:
    matchLabels:
      app: payment-api
  rules:
  - from:
    - source:
        principals: ["cluster.local/ns/checkout/sa/checkout-service"]
    to:
    - operation:
        methods: ["POST"]
        paths: ["/api/v1/charge"]
```

**Ambient mesh (Istio v1.18+):** Eliminates per-pod sidecar in favour of per-node `ztunnel` proxy for L4 mTLS and shared `waypoint` proxy for L7 policies. Reduces RAM overhead (~100–150MB per pod removed). Recommended for new deployments.

---

### P3.5 — mTLS and SPIFFE/SPIRE Workload Identity

**SPIFFE URI format:** `spiffe://trust-domain/ns/payments/sa/payment-processor`

Every workload gets an SVID — an X.509 certificate with this URI as the Subject Alternative Name. The SVID:
- Is cryptographically bound to the workload's ServiceAccount and namespace
- Is automatically rotated (default 1-hour TTL)
- Can be validated by any SPIFFE-compliant verifier without cluster-specific knowledge

**SPIRE for multi-cluster / on-premises scenarios:**
```yaml
# SPIRE server config for VKS/on-prem
server:
  trust_domain: "bank.internal"
  data_dir: "/opt/spire/data/server"
  log_level: "INFO"
  federation:
    bundle_endpoint:
      address: "0.0.0.0"
      port: 8443
```

---

### P3.6 — Egress Controls

**Four-layer egress enforcement model:**

1. **NetworkPolicy default-deny egress** — established at namespace creation (see P3.1)
2. **Cilium `toFQDNs`** — DNS-aware egress for external SaaS endpoints
3. **Istio egress gateway** — all external traffic exits through a dedicated gateway with audit logging
4. **`NetworkSet` / CIDR blocks** — named external ranges for environments using Calico

**Istio egress gateway pattern:**

```yaml
apiVersion: networking.istio.io/v1beta1
kind: ServiceEntry
metadata:
  name: stripe-api
  namespace: payments
spec:
  hosts:
  - api.stripe.com
  ports:
  - number: 443
    name: https
    protocol: HTTPS
  resolution: DNS
  location: MESH_EXTERNAL
---
apiVersion: networking.istio.io/v1beta1
kind: VirtualService
metadata:
  name: direct-stripe-through-egress
spec:
  hosts:
  - api.stripe.com
  gateways:
  - mesh
  - istio-egressgateway
  tls:
  - match:
    - gateways: [mesh]
      port: 443
      sniHosts: [api.stripe.com]
    route:
    - destination:
        host: istio-egressgateway.istio-system.svc.cluster.local
```

---

## 4. P1 — Identity & Access Control

> **Pillar colour:** Purple | **Governing principle:** Two identity planes, zero overlap

### The two identity planes

**Human identity** — engineers, operators, SREs reaching the API server via `kubectl`. Federated through corporate IdP via OIDC. Session-scoped.

**Workload identity** — pods, controllers calling the API server or downstream services. Cryptographically bound to ServiceAccount. Request-scoped.

Mixing them — mounting a human engineer's credentials in a pod — is the original sin of Kubernetes IAM.

---

### P1.1 — RBAC Architecture

**Role taxonomy for enterprise:**

| Role | Scope | Verbs | Who holds it |
|------|-------|-------|-------------|
| `namespace-viewer` | Namespace | get, list, watch | Audit, read-only |
| `namespace-developer` | Namespace | above + create, update (no RBAC, no secrets) | App developers |
| `namespace-admin` | Namespace | full (no cluster resources) | Tech lead, via JIT |
| `platform-operator` | Cluster | read nodes, namespaces, PVs | SRE platform team |
| `cluster-admin` | Cluster | all | Break-glass only |

**Aggregated ClusterRoles (preferred over monolithic roles):**

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: platform-operator
aggregationRule:
  clusterRoleSelectors:
  - matchLabels:
      rbac.platform/aggregate-to-operator: "true"
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: node-reader
  labels:
    rbac.platform/aggregate-to-operator: "true"
rules:
- apiGroups: [""]
  resources: ["nodes"]
  verbs: ["get", "list", "watch"]
```

**The no-wildcard-verbs rule:** `verbs: ["*"]` and `resources: ["*"]` are banned outside system namespaces. Enforce with `rbac-tool` and `kubectl-who-can` in the CI pipeline.

---

### P1.2 — OIDC and SSO Integration

**API server OIDC flags:**

```bash
--oidc-issuer-url=https://dex.your-platform.internal
--oidc-client-id=kubernetes
--oidc-username-claim=email
--oidc-groups-claim=groups
--oidc-username-prefix=oidc:
--oidc-groups-prefix=oidc:
```

**IdP selection:**

| IdP | Best for | Group claim notes | Token TTL control |
|----|---------|------------------|------------------|
| Azure AD / Entra ID | Microsoft-aligned enterprises | >200 groups: use Graph API or Dex filter | Conditional Access |
| Dex | Federation broker (LDAP, SAML, OAuth2) | Configurable filtering | Built-in |
| Keycloak | Self-hosted, complex policy | Full control | Client scope |
| Okta | SaaS-first enterprises | Group push | Okta policies |

**Target token TTL:** 15 minutes for `kubectl` access in regulated environments. Use `kubelogin` for transparent token refresh.

**MFA enforcement:** Happens at the IdP layer via Conditional Access (Azure AD) or Authentication Policy (Keycloak). The API server validates the token but cannot see how it was issued. Governance control = conditional access policy requiring MFA for all tokens issued for the Kubernetes audience.

---

### P1.3 — Workload Identity

**IRSA (AWS EKS) pattern:**

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: payment-processor
  namespace: payments
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789:role/payment-processor-role
---
spec:
  serviceAccountName: payment-processor
  volumes:
  - name: aws-token
    projected:
      sources:
      - serviceAccountToken:
          audience: sts.amazonaws.com
          expirationSeconds: 3600
          path: token
```

**Platform comparison:**

| Platform | Mechanism | Key rotation | Cloud dependency |
|---------|----------|-------------|-----------------|
| EKS / IRSA | OIDC token → STS | Automatic | AWS IAM |
| GKE Workload Identity | OIDC token → GCP SA | Automatic | GCP IAM |
| Azure Workload Identity | OIDC token → Azure MI | Automatic | Azure AD |
| VKS / on-prem | SPIFFE/SPIRE SVID | Automatic (1h TTL) | None |

**Zero-static-credentials rule:** No `AWS_ACCESS_KEY_ID`, no `client_secret`, no API tokens in ConfigMaps, no credentials in environment variables. Every credential must be time-bounded and workload-scoped.

---

### P1.4 — Just-in-Time Access

**JIT AccessRequest custom resource:**

```yaml
apiVersion: access.platform.io/v1
kind: AccessRequest
metadata:
  name: incident-2024-01-15-payments
spec:
  principal: "oidc:engineer@bank.com"
  role: "namespace-admin"
  namespace: "payments"
  duration: "2h"
  justification: "P1 incident — payment processing degraded"
  approvers: ["platform-lead@bank.com"]
```

A controller creates the `RoleBinding` on approval and deletes it when TTL expires.

**Break-glass procedure:**
1. Sealed credential in HSM-backed vault (not Kubernetes Secrets)
2. Access requires two authorised parties (dual control)
3. Every use auto-pages the security team
4. Session recorded at OS level (independent of Teleport availability)
5. Credential rotated immediately after use
6. Procedure tested quarterly

**Tooling:** Teleport for production JIT — proxies `kubectl`, records every `kubectl exec` keystroke, enforces per-session MFA, produces SIEM-consumable audit logs.

---

### P1.5 — Service Account Hardening

**Four mandatory controls:**

**1. Disable auto-mounting globally:**
```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: default
  namespace: payments
automountServiceAccountToken: false
```

**2. One ServiceAccount per workload — never share or use `default`.**

**3. Bound projected tokens with short TTL:**
```yaml
volumes:
- name: kube-api-token
  projected:
    sources:
    - serviceAccountToken:
        audience: https://kubernetes.default.svc.cluster.local
        expirationSeconds: 1800
        path: token
```

**4. RBAC scoped to minimum API surface** — most application pods need zero Kubernetes API access.

---

### P1.6 — Privileged Identity Management

`cluster-admin` is not a role — it is a disaster waiting to happen. Treat it as a break-glass credential with dual-control access.

**PIM integration model:**
- Azure AD PIM or Okta PAM handles elevation workflow
- Time-limited role activation with MFA step-up
- Kubernetes RBAC binds to the elevated IdP group (e.g., `oidc:k8s-platform-admin-elevated`)
- Group populated only while PIM request is active

**Audit log levels for privileged namespaces:**

```yaml
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
- level: RequestResponse
  namespaces: ["kube-system", "cert-manager", "vault", "payments"]
  verbs: ["create", "update", "patch", "delete"]
- level: Metadata
  omitStages: [RequestReceived]
```

### RBAC Anti-patterns

| Anti-pattern | Risk | Remediation |
|-------------|------|-------------|
| `verbs: ["*"]` on any non-system role | Full resource control if compromised | Enumerate specific verbs |
| `resources: ["*"]` on any non-system role | Access to Secrets, ConfigMaps, everything | Enumerate specific resources |
| `ClusterRoleBinding` to a non-platform user | Cluster-wide access for namespace need | Use `RoleBinding` + `ClusterRole` |
| Default ServiceAccount with RBAC bindings | Every pod in namespace inherits bindings | Bind to named ServiceAccounts only |
| Long-lived ServiceAccount tokens (Secrets) | Tokens don't expire | Migrate to projected token volumes |
| `cluster-admin` as standing grant | Total cluster compromise on credential loss | JIT + break-glass only |
| Shared kubeconfig credentials | Cannot attribute actions to individuals | Individual OIDC identities only |
| `kubectl exec` without session recording | No audit trail | Enforce via Teleport |

---

## 5. P5 — Secrets Management

> **Pillar colour:** Teal | **Governing principle:** Kubernetes Secrets are a transport, not a store

### Governing principle

The native `Secret` object in Kubernetes is base64-encoded, not encrypted, stored in etcd in plaintext without an encryption provider, and never rotated automatically. Using it as your authoritative secrets store is the most common and most dangerous mistake in enterprise Kubernetes.

The source of truth is always an external secrets backend. The Kubernetes Secret object, if it exists at all, is ephemeral, auto-generated, and automatically refreshed. No human ever writes `kubectl create secret` in production.

---

### P5.1 — HashiCorp Vault Architecture

**HA deployment on Kubernetes (Raft storage):**

```yaml
server:
  ha:
    enabled: true
    replicas: 3
    raft:
      enabled: true
      config: |
        ui = true
        listener "tcp" {
          tls_cert_file = "/vault/userconfig/vault-tls/tls.crt"
          tls_key_file  = "/vault/userconfig/vault-tls/tls.key"
        }
        storage "raft" {
          path = "/vault/data"
          retry_join {
            leader_api_addr = "https://vault-0.vault-internal:8200"
          }
        }
```

**Secret engines and their use cases:**

| Engine | Mount path | Use case | Dynamic? |
|--------|-----------|---------|---------|
| KV v2 | `kv/` | Static secrets (API keys, certificates) | No |
| PKI | `pki/` | Certificate issuance (replaces manual PKI) | Yes |
| Database | `database/` | DB credentials (PostgreSQL, Oracle, MySQL) | Yes |
| Transit | `transit/` | Encryption-as-a-service, KMS for etcd | N/A |
| AWS | `aws/` | Dynamic IAM credentials | Yes |
| Azure | `azure/` | Dynamic Azure service principal | Yes |
| Kubernetes | `auth/kubernetes/` | Auth method for pods | Auth |

**Vault Kubernetes auth method:**

```bash
vault write auth/kubernetes/config \
  kubernetes_host="https://kubernetes.default.svc.cluster.local" \
  kubernetes_ca_cert=@/var/run/secrets/kubernetes.io/serviceaccount/ca.crt

vault write auth/kubernetes/role/payment-processor \
  bound_service_account_names=payment-processor \
  bound_service_account_namespaces=payments \
  policies=payment-processor-policy \
  ttl=1h
```

---

### P5.2 — External Secrets Operator

ESO watches `ExternalSecret` CRDs and reconciles them into native Kubernetes Secrets.

**Object hierarchy:**
- `ClusterSecretStore` — platform-owned, cluster-scoped backend connection
- `SecretStore` — namespace-scoped backend connection
- `ExternalSecret` — application team's resource declaring what to fetch

```yaml
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: payment-db-credentials
  namespace: payments
spec:
  refreshInterval: 1h
  secretStoreRef:
    name: vault-backend
    kind: ClusterSecretStore
  target:
    name: payment-db-secret
    creationPolicy: Owner
  data:
  - secretKey: username
    remoteRef:
      key: payments/database/credentials
      property: username
  - secretKey: password
    remoteRef:
      key: payments/database/credentials
      property: password
```

**Force immediate reconciliation on emergency rotation:**
```bash
kubectl annotate externalsecret payment-api-key \
  force-sync=$(date +%s) --overwrite
```

---

### P5.3 — CSI Secrets Store Driver

CSI mounts secrets directly as pod files — bypassing the Kubernetes Secret object entirely. Nothing touches etcd.

**When to prefer CSI over ESO:**
- Zero Kubernetes Secrets in etcd required for the most sensitive credentials
- Application reads credentials from files
- Fail-closed semantics needed (pod won't start if backend unavailable)

```yaml
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata:
  name: payment-db-vault
  namespace: payments
spec:
  provider: vault
  parameters:
    vaultAddress: "https://vault.vault.svc.cluster.local:8200"
    roleName: "payment-processor"
    objects: |
      - objectName: "db-username"
        secretPath: "payments/database/credentials"
        secretKey: "username"
      - objectName: "db-password"
        secretPath: "payments/database/credentials"
        secretKey: "password"
```

---

### P5.4 — Dynamic Injection: Vault Agent

**Sidecar injector pattern (annotation-driven):**

```yaml
annotations:
  vault.hashicorp.com/agent-inject: "true"
  vault.hashicorp.com/role: "payment-processor"
  vault.hashicorp.com/agent-inject-secret-config.txt: "payments/database/credentials"
  vault.hashicorp.com/agent-inject-template-config.txt: |
    {{- with secret "payments/database/credentials" -}}
    db.url=jdbc:postgresql://db.internal:5432/payments
    db.user={{ .Data.data.username }}
    db.password={{ .Data.data.password }}
    {{- end }}
```

**Pattern selection guide:**

| Pattern | Secret in etcd? | Rotation w/o restart? | Overhead | Best for |
|---------|---------------|----------------------|----------|---------|
| ESO → K8s Secret | Yes | On ESO refresh | Low | Env vars, broad compat |
| CSI Driver | No (optional) | Polling interval | Medium | File-based, fail-closed |
| Vault Agent sidecar | No | Continuous renewal | Medium-high | Sensitive creds, long-lived pods |
| Vault Agent init | No | Pod restart required | Low | Batch jobs |

---

### P5.5 — Secret Rotation

**Dynamic secrets (Vault database engine) — automatic:**
- Vault creates a real database user with TTL on request
- Vault Agent sidecar renews lease before expiry
- On lease expiry, Vault drops the database user at the DB level
- No static database password exists anywhere

**Static secrets (Vault KV) — ESO refresh cycle:**
- Update value in Vault KV
- ESO picks up on next `refreshInterval`
- Force immediate: `kubectl annotate externalsecret ... force-sync=$(date +%s) --overwrite`

**File-based rotation without pod restart:**
Applications must watch credential files for changes and reload in-process. Spring Boot `@RefreshScope`, connection pool reconnect logic, and configuration reload endpoints enable this. Environment variables cannot update without a pod restart — this drives the strong recommendation for file-based secret delivery over env vars for any credential that rotates.

**Rotation failure detection (Prometheus alerts):**
```yaml
- alert: ExternalSecretSyncError
  expr: externalsecrets_sync_calls_error > 0
  for: 5m
  labels:
    severity: critical

- alert: VaultUnsealed
  expr: vault_core_active != 1
  labels:
    severity: critical
```

---

### P5.6 — KMS and Envelope Encryption

**Envelope encryption model:**
- **DEK (Data Encryption Key):** Fresh AES-256 key per secret, encrypts the secret value
- **KEK (Key Encryption Key):** KMS-managed key, encrypts the DEK
- Only the encrypted DEK persists alongside encrypted data in etcd
- The plaintext DEK never persists; the KMS key never leaves the KMS

**KMS provider options:**

| Provider | Environment | Plugin | Key rotation |
|---------|------------|--------|-------------|
| AWS KMS | EKS / hybrid | AWS KMS Plugin (DaemonSet) | Automatic |
| Azure Key Vault | AKS | AKS managed | Azure RBAC |
| GCP Cloud KMS | GKE | GKE managed | GCP IAM |
| Vault Transit | On-premises / VKS | Vault KMS Plugin | Vault policy |

**Vault Transit as KMS (on-premises reference):**
```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
- resources: [secrets, configmaps]
  providers:
  - kms:
      apiVersion: v2
      name: vault-transit
      endpoint: unix:///var/run/kmsplugin/socket.sock
      timeout: 3s
  - identity: {}
```

**KEK rotation SLA:**
- Standard workloads: annual rotation
- PCI-DSS cardholder data environments: every 90 days
- On suspected compromise: immediate rotation + re-encryption pass

**Re-encryption after KEK rotation:**
```bash
kubectl get secrets -A -o json | kubectl replace -f -
```

### Secrets Anti-patterns

| Anti-pattern | Risk | Remediation |
|-------------|------|-------------|
| Static credentials in hand-crafted Secrets | No rotation, no audit trail | Replace with ESO or CSI from Vault |
| Credentials in ConfigMap | Unencrypted even with encryption provider | Use Secret objects with ESO |
| Credentials in env vars from Secret | Visible in `kubectl describe pod` | Switch to file-based delivery |
| Long-lived database passwords | Exfiltration = permanent access | Vault database engine (dynamic creds) |
| `aescbc` provider with local key | Key on disk of control plane node | Replace with KMS provider |
| Vault KV v1 | No versioning, no soft-delete | Migrate to KV v2 |
| Shared Vault AppRole across services | Compromise = access to all services | One role per ServiceAccount |
| `refreshInterval: 0` on ExternalSecret | Stale secrets permanently | Set finite interval (1h default) |
| Vault root token used operationally | No policy restrictions | Revoke after init; use operator tokens |
| Secrets committed to Git (even SOPS) | SOPS key compromise = all secrets | Use ESO with live backend as source |

---

## 6. P4 — Runtime Security

> **Pillar colour:** Coral | **Governing principle:** Defence at the syscall boundary

### Governing principle

Every other security layer operates above the kernel. NetworkPolicy controls packets. RBAC controls API calls. mTLS controls service connections. Runtime security controls what the process itself is allowed to do at the OS level — which syscalls it can invoke, which files it can write, which capabilities it holds, and whether its behaviour deviates from a known-good baseline.

---

### P4.1 — Pod Security Standards

**Three profiles:**

| Profile | Use case | Key restrictions |
|---------|---------|-----------------|
| Privileged | System namespaces only | None |
| Baseline | Legacy workloads in migration | Blocks privileged, hostPID, most hostPath |
| Restricted | All application workloads (target) | runAsNonRoot, no privilege escalation, seccomp required, drop ALL caps |

**Namespace enforcement (Restricted as default):**

```yaml
metadata:
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: latest
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
```

**Migration workflow:** Deploy in `audit` mode → generate violation report → remediate → switch to `enforce`. Running `enforce` on a cluster with existing violations causes a production incident (existing pods run; they cannot restart after a node failure).

---

### P4.2 — Seccomp Profiles

**RuntimeDefault (mandatory minimum):**
```yaml
securityContext:
  seccompProfile:
    type: RuntimeDefault
```

Blocks ~170 syscalls used in container escape: `ptrace`, `kexec_load`, `mount`, `reboot`, `create_module`, and others.

**Custom Localhost profile workflow:**
1. Capture all syscalls under representative load (inspektor-gadget or strace)
2. Generate minimal profile (`seccomp-gen` or `oci-seccomp-bpf-hook`)
3. Distribute to nodes via DaemonSet
4. Run in audit mode for one release cycle
5. Switch to enforce

```yaml
securityContext:
  seccompProfile:
    type: Localhost
    localhostProfile: profiles/payment-api.json
```

**JVM note:** JDK 8/11 may trigger `prctl` and `clone3` violations under some Seccomp profiles. JDK 17+ handles `RuntimeDefault` cleanly. Use `SCMP_ACT_LOG` during audit phase for older JDKs.

---

### P4.3 — AppArmor and SELinux

**AppArmor profile example (payment API):**
```
/usr/bin/java {
  /etc/ssl/certs/** r,
  /app/config/** r,
  /tmp/** rw,
  /proc/self/** r,
  network tcp,
  deny /etc/passwd w,
  deny /etc/shadow rw,
  deny /bin/sh rx,
  deny /bin/bash rx,
}
```

**Apply via pod annotation:**
```yaml
metadata:
  annotations:
    container.apparmor.security.beta.kubernetes.io/payment-api: localhost/payment-api-profile
```

**SELinux MCS (Multi-Category Security):** Each pod gets unique MCS category pair (e.g., `s0:c123,c456`). Files written by the pod are labelled with the pod's MCS categories. Other pods with different MCS categories cannot read those files — even as root.

**OS selection:** Ubuntu/Debian nodes → AppArmor. RHEL/CentOS/Bottlerocket nodes → SELinux. They are mutually exclusive in the kernel. Homogeneous node OS is strongly preferred for regulated environments.

---

### P4.4 — Falco Runtime Detection

**High-value rules for banking environments:**

```yaml
- rule: Shell spawned in payment container
  desc: Shell execution in production payment pod
  condition: >
    container and
    k8s.ns.name = "payments" and
    proc.name in (shell_binaries)
  priority: CRITICAL
  tags: [container, shell, mitre_execution, pci_dss]

- rule: Unexpected outbound connection from payment pod
  desc: Connection to non-whitelisted external IP
  condition: >
    outbound and
    k8s.ns.name = "payments" and
    not fd.sip in (allowed_payment_destinations)
  priority: WARNING

- rule: Sensitive file read by unexpected process
  desc: Service account token read by non-kubelet process
  condition: >
    open_read and
    fd.name startswith "/var/run/secrets/kubernetes.io" and
    not proc.name in (allowed_token_readers)
  priority: ERROR
```

**Alert routing via Falcosidekick:**

| Priority | Destination |
|---------|------------|
| CRITICAL | PagerDuty (immediate) + SIEM + Slack-security |
| ERROR | SIEM + Slack-security |
| WARNING | SIEM |
| INFO | SIEM (async batch) |

---

### P4.5 — eBPF and Tetragon

**Architecture distinction:** Falco detects and alerts. Tetragon detects, alerts, and **enforces** — in the kernel, at the point of the system call, before the action completes.

**Tetragon TracingPolicy — block shell execution:**

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: block-shell-exec
spec:
  kprobes:
  - call: "sys_execve"
    syscall: true
    args:
    - index: 0
      type: "string"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Postfix"
        values: ["/bash", "/sh", "/zsh", "/dash"]
      matchActions:
      - action: Sigkill
```

**Falco vs Tetragon operational model:**

| Dimension | Falco | Tetragon |
|----------|-------|---------|
| Enforcement | Alert only (Talon for response) | In-kernel SIGKILL / SIGSTOP |
| Latency | Detect after the fact | Block before completion |
| Rule language | YAML conditions | TracingPolicy CRD |
| MITRE mapping | Built-in | Manual |
| Reference use | Detection + SIEM | Hard enforcement |

Deploy both: Falco for detection and SIEM integration; Tetragon for hard enforcement of zero-tolerance scenarios.

---

### P4.6 — Immutable Containers

**Mandatory `securityContext` for all production containers:**

```yaml
securityContext:
  readOnlyRootFilesystem: true
  allowPrivilegeEscalation: false
  runAsNonRoot: true
  runAsUser: 10001
  runAsGroup: 10001
  capabilities:
    drop: [ALL]
    add: []             # NET_BIND_SERVICE only if port < 1024 (avoid this)

# Pod-level
spec:
  hostPID: false
  hostNetwork: false
  hostIPC: false
  containers:
  - securityContext:
      privileged: false
```

**`readOnlyRootFilesystem: true`** blocks: writing malware to disk, modifying application binaries, writing shell scripts for later execution. Applications declare writable paths explicitly via `emptyDir` mounts.

**Distroless base images:** `gcr.io/distroless/java21` contains no shell, no package manager, no debugging tools. Even if `readOnlyRootFilesystem` is bypassed, there is nothing to execute.

**`privileged: true` exception process:**
- Zero instances in any workload namespace — ever
- Enforced at admission by PSS Restricted and Gatekeeper
- All legitimate uses (CSI drivers, CNI, Falco, Tetragon) run in system namespaces
- Every `privileged: true` grant tracked in a register, reviewed quarterly
- Critical finding if found in a workload namespace: remediate within 24 hours

### securityContext Anti-patterns

| Anti-pattern | Attack vector | Enforcement |
|-------------|--------------|-------------|
| `privileged: true` in workload namespace | Full host access | PSS Restricted + Gatekeeper |
| `allowPrivilegeEscalation: true` | `setuid` escalation | PSS Restricted |
| `readOnlyRootFilesystem: false` | Malware to disk | Kyverno policy |
| `capabilities.drop` absent | NET_RAW and others retained | PSS Restricted |
| `runAsUser: 0` | Root in container | PSS Restricted |
| `hostPID: true` in workload namespace | Visibility into all host processes | PSS Baseline |
| `hostNetwork: true` in workload namespace | Bypass NetworkPolicy | PSS Baseline |
| No `seccompProfile` | Full syscall surface | PSS Restricted + Kyverno |
| `hostPath` volume mounts | Direct host filesystem access | PSS Baseline |
| Image tag `latest` | Non-deterministic runtime | Kyverno policy |

---

## 7. P2 — Supply Chain Security

> **Pillar colour:** Amber | **Governing principle:** Trust nothing that hasn't been verified at every stage

### Governing principle: chain of custody from code to pod

A cluster is only as secure as the artefacts running inside it. Supply chain security answers one question for every container: *can I prove, cryptographically, that this artefact is what it claims to be, was built by a process I trust, and contains no known critical vulnerabilities?*

Every link in the chain is signed, attested, and verified. A break in the chain is an admission block.

---

### P2.1 — Image Signing

**Cosign keyed signing (KMS-backed — enterprise production):**

```bash
# Sign with AWS KMS key
cosign sign \
  --key awskms:///arn:aws:kms:eu-west-1:123456789:key/mrk-abc123 \
  registry.internal/payments/payment-api:sha256-abc123

# Verify (at admission or manually)
cosign verify \
  --key awskms:///arn:aws:kms:eu-west-1:123456789:key/mrk-abc123 \
  registry.internal/payments/payment-api:sha256-abc123
```

**Cosign keyless signing (OIDC-based — CI/CD integration):**

```bash
# From GitHub Actions — OIDC token auto-detected
cosign sign \
  --oidc-issuer https://token.actions.githubusercontent.com \
  registry.internal/payments/payment-api:sha256-abc123
```

**Cosign vs Notary v2 selection:**

| Aspect | Cosign / Sigstore | Notary v2 / TUF |
|--------|------------------|-----------------|
| Trust model | Single key or OIDC identity | Multi-role TUF hierarchy |
| Key compromise blast radius | All signed images | Only images signed with compromised key |
| CI/CD integration | Excellent (keyless) | Good |
| Air-gap support | Yes | Yes |
| Regulatory preference | Simple regulated environments | Complex governance requirements |

**Key rotation process:**
1. Generate new KMS key
2. Update admission policy to accept both old and new key signatures
3. Re-sign all production images with new key
4. Remove old key from admission policy
5. Schedule old KMS key deletion

---

### P2.2 — Admission Control

**Kyverno image signature verification (recommended for supply chain):**

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: verify-image-signature
spec:
  validationFailureAction: Enforce
  background: false
  rules:
  - name: verify-cosign-signature
    match:
      any:
      - resources:
          kinds: [Pod]
    verifyImages:
    - imageReferences: ["registry.internal/*"]
      attestors:
      - count: 1
        entries:
        - keyless:
            subject: "https://github.com/org/*"
            issuer: "https://token.actions.githubusercontent.com"
            rekor:
              url: https://rekor.sigstore.dev
```

**Registry allowlist policy:**

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: restrict-image-registries
spec:
  validationFailureAction: Enforce
  rules:
  - name: registry-allowlist
    match:
      any:
      - resources:
          kinds: [Pod]
    exclude:
      any:
      - resources:
          namespaces: [kube-system, cert-manager, vault]
    validate:
      message: "Images must come from registry.internal"
      pattern:
        spec:
          containers:
          - image: "registry.internal/*"
          initContainers:
          - image: "registry.internal/*"
```

**Gatekeeper vs Kyverno:**

| Dimension | OPA Gatekeeper | Kyverno |
|----------|---------------|---------|
| Policy language | Rego (powerful, steep curve) | YAML (accessible) |
| Image verification | Via Policy Controller | Native (`verifyImages`) |
| Mutation support | Via `Assign` CRD | Native `mutate` rules |
| Best for | Complex policy logic | Greenfield, supply chain controls |

---

### P2.3 — SBOM Generation and Attestation

**Generate SBOM with Syft:**

```bash
# SPDX format (ISO standard — required for regulatory submissions)
syft registry.internal/payments/payment-api:sha256-abc123 \
  -o spdx-json > payment-api.sbom.spdx.json

# CycloneDX format (richer tooling consumption — Dependency-Track)
syft registry.internal/payments/payment-api:sha256-abc123 \
  -o cyclonedx-json > payment-api.sbom.cdx.json
```

**Attach as signed Cosign attestation:**

```bash
cosign attest \
  --key awskms:///arn:aws:kms:eu-west-1:123456789:key/mrk-abc123 \
  --predicate payment-api.sbom.spdx.json \
  --type https://spdx.dev/Document \
  registry.internal/payments/payment-api:sha256-abc123
```

**Verify SBOM attestation at admission (Kyverno):**

```yaml
verifyImages:
- imageReferences: ["registry.internal/*"]
  attestations:
  - predicateType: https://spdx.dev/Document
    attestors:
    - entries:
      - keys:
          publicKeys: |-
            -----BEGIN PUBLIC KEY-----
            ...
            -----END PUBLIC KEY-----
```

**Dependency-Track integration:** Every production image SBOM auto-imported at build time. Dependency-Track API feeds findings back to CI, blocking deploys on critical vulnerability discoveries.

---

### P2.4 — Vulnerability Scanning

**Trivy CI gate:**

```bash
trivy image \
  --exit-code 1 \
  --severity CRITICAL,HIGH \
  --ignore-unfixed \
  registry.internal/payments/payment-api:sha256-abc123
```

**Scanner comparison:**

| Scanner | OS packages | Language libs | SBOM output | K8s operator | Air-gap |
|---------|-----------|--------------|------------|-------------|---------|
| Trivy | Excellent | Excellent | SPDX + CycloneDX | Yes | Yes |
| Grype | Excellent | Excellent | CycloneDX | No | Yes |
| Snyk | Good | Excellent | CycloneDX | Yes | No |
| Clair | Good | Limited | No | Via Quay | Yes |

**CVE SLA for container images:**

| Severity | CVSS | Rebuild SLA |
|---------|------|------------|
| Critical | ≥ 9.0 | 24 hours |
| High | 7.0–8.9 | 72 hours |
| Medium | 4.0–6.9 | 14 days |
| Low | < 4.0 | Next sprint |

**VEX documents:** For CVEs present in the image but unreachable by the application's code path, a VEX `not_affected` assertion is stored as a Cosign attestation. Trivy respects VEX during scanning, suppressing the finding with an auditable trail.

---

### P2.5 — Trusted Registry Policy

**Harbor (on-premises / VKS reference):**
- OCI-compliant storage
- Built-in Trivy scanning on push
- Cosign signature storage
- RBAC for registry access
- Audit logging for every pull and push
- Content trust enforcement (block pull of unsigned images)

**Immutable image tags — enforce digest references in production:**

```yaml
# Banned in production manifests
image: registry.internal/payments/payment-api:latest

# Required in production
image: registry.internal/payments/payment-api:sha256-abc123def456...
```

**Image promotion pipeline (same digest across environments):**

```
CI Build → registry.internal/payments/payment-api:sha256-abc123
         → Scan + Sign + SBOM attest
         → Deploy to dev (same digest)
         → Integration tests pass → Deploy to staging (same digest)
         → UAT pass → Deploy to prod (same digest)
```

The same image digest runs in dev, staging, and production. Security properties verified in dev hold in production.

---

### P2.6 — Build Pipeline Security and SLSA Provenance

**SLSA framework levels:**

| Level | Build definition | Provenance | Build isolation | Controls |
|-------|----------------|-----------|----------------|---------|
| L1 | Documented | Generated | Any | Basic provenance |
| L2 | Version-controlled | Signed | Service-hosted | CI service signed |
| L3 | Version-controlled | Signed | Hermetic | No external network at build |
| L4 | Two-party reviewed | Signed | Hermetic + 2-party | Maximum trust |

**Target for regulated environments: SLSA L2 minimum, L3 for payment workloads.**

**Dependency pinning examples:**

```
# Python pip-compile with hashes
requests==2.31.0 \
    --hash=sha256:58cd2187423839...

# Go — go.sum provides module hashes automatically

# Node — package-lock.json integrity field
# Maven — <dependency> with checksum verification plugin
```

**Dependency confusion prevention:**
- Hermetic builds: internal-only registry access, no public internet at build time
- Explicit registry scoping in package manager config
- Kyverno admission policy blocks images without signed provenance attestation

### The Pipeline Chain of Custody

```
Source commit (signed Git tag)
    ↓ Tekton / GitHub Actions build
SLSA provenance attestation (signed, stored in Rekor)
    ↓ Trivy scan — no CRITICAL/HIGH unfixed
Vulnerability scan attestation (stored in OCI registry)
    ↓ Syft — SPDX + CycloneDX
SBOM attestation (stored in OCI registry)
    ↓ cosign sign (KMS key)
Image signature (stored in OCI registry)
    ↓
Kyverno admission control verifies:
  ✓ Image from registry.internal
  ✓ Signature valid (KMS or keyless OIDC)
  ✓ SBOM attestation present
  ✓ Provenance from trusted CI workflow
    ↓
Pod admitted to cluster
```

If any link breaks — unsigned image, missing SBOM attestation, untrusted CI workflow — the pod is rejected at admission.

---

## 8. Maturity Model & Implementation Roadmap

### Maturity levels per pillar

| Level | Name | Description |
|-------|------|-------------|
| 0 | None | No controls in place |
| 1 | Initial | Ad hoc controls, not enforced |
| 2 | Defined | Policy exists, partially enforced |
| 3 | Managed | Policy enforced, monitored, and audited |
| 4 | Optimising | Automated remediation, continuous improvement |

### Recommended implementation sequence

**Quarter 1 — Foundation (P8 + P1 basics)**
- Deploy kube-bench, reach CIS L1 compliance
- Implement OIDC/SSO for all human cluster access
- Enforce `cluster-admin` as break-glass only
- Enable etcd encryption with KMS provider
- Apply default-deny NetworkPolicy to all application namespaces

**Quarter 2 — Admission and Supply Chain (P2 + P4 basics)**
- Deploy Kyverno with registry allowlist
- Implement image signing in CI pipeline (Cosign)
- Enforce Pod Security Standards (Restricted profile)
- Apply mandatory `securityContext` template
- Enable Seccomp RuntimeDefault cluster-wide

**Quarter 3 — Service Mesh and Secrets (P3 + P5)**
- Deploy Istio with `PeerAuthentication: STRICT`
- Implement Vault HA with Kubernetes auth method
- Migrate top-10 highest-sensitivity secrets to Vault dynamic credentials
- Deploy External Secrets Operator for remaining static secrets
- Implement Cilium with `toFQDNs` egress policies

**Quarter 4 — Detection and Full Coverage (P4 full + P7)**
- Deploy Falco with SIEM integration
- Deploy Tetragon with shell-execution enforcement
- Implement SBOM generation and attestation in pipeline
- Enable Vulnerability continuous scanning with Trivy Operator
- Complete JIT access implementation for all privileged operations
- Conduct first full security posture review against regulatory controls

### Compliance control mapping

| Control | PCI-DSS v4 | DORA | ISO 27001 |
|---------|-----------|------|-----------|
| P1 RBAC + OIDC | Req 7, 8 | Art 9 | A.9 |
| P2 Supply chain | Req 6, 12 | Art 8 | A.12, A.14 |
| P3 Network segmentation | Req 1 | Art 9 | A.13 |
| P4 Runtime security | Req 5, 6 | Art 10 | A.12 |
| P5 Secrets / encryption | Req 3, 4 | Art 9 | A.10 |
| P6 Data protection | Req 3, 4 | Art 9 | A.10 |
| P7 Observability | Req 10, 12 | Art 17 | A.12, A.16 |
| P8 Platform hardening | Req 2, 6 | Art 9 | A.12, A.14 |

---

## Reference: Key Tools and Technologies

| Domain | Tool | Purpose | License |
|--------|------|---------|---------|
| CIS scanning | kube-bench | CIS Benchmark automated scan | Apache 2.0 |
| Admission | Kyverno | YAML-native policy engine | Apache 2.0 |
| Admission | OPA Gatekeeper | Rego policy engine | Apache 2.0 |
| Image signing | Cosign (Sigstore) | OCI image signing | Apache 2.0 |
| Image signing | Notation (Notary v2) | TUF-backed signing | Apache 2.0 |
| SBOM | Syft | SPDX / CycloneDX generation | Apache 2.0 |
| SBOM analysis | Dependency-Track | Component vulnerability tracking | Apache 2.0 |
| Vuln scanning | Trivy | Image + SBOM scanning | Apache 2.0 |
| Vuln scanning | Trivy Operator | Continuous cluster scanning | Apache 2.0 |
| CNI | Cilium | eBPF networking + L7 policy | Apache 2.0 |
| CNI | Antrea | OVS + NSX integration | Apache 2.0 |
| CNI | Calico | BGP routing + NetworkPolicy | Apache 2.0 |
| Service mesh | Istio | mTLS + traffic management | Apache 2.0 |
| Workload ID | SPIRE | SPIFFE identity for on-prem | Apache 2.0 |
| Secrets | HashiCorp Vault | Enterprise secrets management | BSL / Enterprise |
| Secrets | External Secrets Op. | ESO controller | Apache 2.0 |
| Secrets | CSI Secrets Store | Volume-based secret delivery | Apache 2.0 |
| PKI | cert-manager | Certificate lifecycle automation | Apache 2.0 |
| Runtime | Falco | Syscall-based threat detection | Apache 2.0 |
| Runtime | Tetragon | eBPF enforcement (Cilium) | Apache 2.0 |
| JIT access | Teleport | Privileged access management | Apache 2.0 / Enterprise |
| Ingress | Nginx Ingress | HTTP/1.1, HTTP/2 ingress | Apache 2.0 |
| Ingress | Contour | Envoy-based, Gateway API | Apache 2.0 |
| Registry | Harbor | Enterprise private registry | Apache 2.0 |

---

*Document generated from: Kubernetes Security Reference Architecture deep-dive series*  
*Covers: P1 Identity · P2 Supply Chain · P3 Network · P4 Runtime · P5 Secrets · P8 Platform*  
*Remaining pillars: P6 Data Protection · P7 Observability & Detection*
