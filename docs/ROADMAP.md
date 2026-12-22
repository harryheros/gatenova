# GateNova Roadmap

> **Beyond Firewall. Intelligent Network Security Infrastructure.**

GateNova started as a modern, immutable firewall and network operating system built for clarity, safety, and speed. Over time, our ambition is to evolve GateNova into a unified network security platform that understands the network it protects, surfaces real risks with clear evidence, manages device trust, and assists operators without sacrificing reliability or privacy.

> [!NOTE]
> This roadmap outlines our current strategic direction rather than fixed release commitments or dates. GateNova evolves through real-world testing, security engineering priorities, and feedback from the community and operators. Scope and sequencing may shift as the platform matures.

---

## Foundation (`v1.x` — Shipped & Active)

The `v1.x` series establishes a dependable, enterprise-ready gateway core:

- Immutable A/B system image with signed updates, automatic rollback, and guided UEFI installation.
- Stateful per-zone firewall with live hit counters, built-in WAN guard, rate-limited drop telemetry, rule match testing, active connection termination, one-click device quarantine, automated threat IP feeds, and country blocking.
- Multi-WAN failover and weighted load balancing, ordered policy-based routing (WAN and WireGuard VPN gateways with kill-switch support), CAKE traffic shaping, and IPv6 prefix delegation.
- Active/Standby High Availability with unicast VRRP virtual IPs and AES-256-GCM encrypted live configuration sync.
- Enterprise administration: RBAC, 2FA, custom and ACME DNS-01 TLS certificates, scoped API tokens, an audit log no one can edit (copied to remote syslog), encrypted backups with diff preview, remote syslog, webhooks, and Prometheus `/metrics`.

---

## Horizon 1 (`v2.0` Direction): Network Intelligence

*Help GateNova deeply understand the network, devices, and traffic it protects.*

- **Native DNSNova & ShieldNova Integration**: Replace the legacy forwarding proxy with a dedicated, sandboxed DNSNova core engine and first-class ShieldNova filtering—unlocking encrypted DNS over TLS, HTTPS (HTTP/2 & HTTP/3), and QUIC, CNAME-cloaked tracker defense, per-network filtering policies, and Newly Observed Domains (NOD) early phishing detection.
- **Smart Device Identification & Asset Inventory**: Passive identification of device vendors, categories, operating hints, and communication relationships to provide a complete asset view per device.
- **Per-Device Privacy Monitoring**: Attribute tracker, telemetry, and suspicious domain activity to individual devices with clear, privacy-first local exposure summaries.
- **Unified Security Event Center**: Bring firewall blocks, threat-feed hits, DNS/privacy blocks, quarantine actions, HA alerts, and authentication events into a single correlated investigation workspace.
- **Pre-Apply Policy Impact Simulator**: Before applying pending configuration changes, automatically detect shadowed or conflicting rules and highlight active connections that would be disrupted.
- **Lightweight Device Behavior Baselines**: Local, bounded-memory anomaly detection highlighting unusual outbound spikes, port scanning, or first-seen high-risk destinations.
- **Attack Surface Visualization**: Interactive view of network zones, exposed services, device reachability, and potential lateral paths.

---

## Horizon 2: Enterprise Security

*Expand GateNova for demanding business, branch, and multi-site environments.*

- **Stateful HA Connection Sync**: Extend Active/Standby failover with live connection state replication so long-lived sessions survive node failover transparently.
- **Zero-Trust Network Access & Micro-Segmentation**: Stronger device identity, least-privilege zone policies, dynamic authorization, and fine-grained east-west controls.
- **Modular Intrusion Detection & Prevention (IDS/IPS)**: Optional, hardware-aware deep inspection modules designed to run independently without degrading core fast-path forwarding on smaller appliances.
- **Standards-Based Threat Intelligence**: Support for STIX/TAXII and MISP feeds unifying malicious IP, domain, and indicator-of-compromise (IoC) intelligence.
- **Centralized Multi-Site Management**: Unified fleet management across distributed GateNova appliances for shared policies, security telemetry, health monitoring, and staged upgrades.
- **Enterprise Security Auditing & Compliance**: Automated configuration posture checks, privilege reviews, risk summaries, and exportable audit evidence bundles.

---

## Horizon 3: Autonomous & Hardware-Rooted Security

*Move thoughtfully from reactive defense toward operator-guided intelligence.*

- **AI Security Analyst (Opt-In & Local-First)**: Natural-language investigation of network health, security timelines, and anomalous behavior—supporting local/private LLM endpoints or bring-your-own-key connectors with redacted summaries and zero silent data upload.
- **Human-Controlled Security Automation (SOAR)**: Structured response playbooks covering threat verification, evidence collection, risk scoring, operator-approved isolation, and safe recovery.
- **Network Digital Twin**: Model topology and policy changes ahead of deployment to evaluate blast radius, attack paths, and failover impact.
- **Hardware-Rooted Security**: TPM 2.0 secret sealing, UEFI Secure Boot integration, measured boot integrity verification, and remote hardware attestation.
- **Application & Encrypted Metadata Intelligence**: Deeper application awareness and encrypted-traffic metadata analysis without invasive TLS interception.
- **Cross-Node Collaborative Defense**: Privacy-preserving threat signal sharing and coordinated response across trusted GateNova deployments.

---

## Core Design Principles

Every feature considered for GateNova must uphold six non-negotiable engineering principles:

1. **Performance First**: Advanced analytics and inspection must never unconditionally degrade core packet forwarding throughput or latency.
2. **Reliability First**: Every network or policy change must remain validated, auditable, reversible, and recoverable from lockouts or failed upgrades.
3. **Privacy First**: Process telemetry locally by default, never upload user network data silently, and enforce strict data minimization for any optional cloud or external integration.
4. **Explainable Security**: Every alert or verdict must carry clear evidence and distinguish confirmed threats from suspicious anomalies and informational signals.
5. **Human-Controlled Automation**: Automated analysis may advise and prepare safe candidate changes, while disruptive actions (isolation, policy rewrites, failover) require explicit operator authorization.
6. **Modular Architecture**: Security engines must remain decoupled and sandboxed so operators can enable, tune, and upgrade capabilities according to their hardware and risk profile.

---

*GateNova — Beyond Firewall.*
