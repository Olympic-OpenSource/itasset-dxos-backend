<!-- SPDX-License-Identifier: Apache-2.0 -->
# Idle Cloud Resources & Rightsizing Governance (FinOps Foundation Framework)

## 1. Scope and Framework Grounding
This policy establishes quantitative criteria for identifying, classifying, and remediating underutilized or zombie compute infrastructure across public cloud providers (Azure and AWS). The governance model follows the **FinOps Foundation Framework** core domain of *Usage Optimization* and *Rate Optimization*, empowering engineering, Lead, and FinOps teams to eliminate wasted cloud expenditure without compromising production reliability.

## 2. Definition of Idle / Zombie Compute Resources
A provisioned virtual machine, container sandbox, or cloud compute asset is classified as an **Idle Resource (Zombie VM)** when empirical telemetry collected in `telemetry_metrics` satisfies all of the following conditions:
- **Sustained Low CPU Threshold:** Average `cpu_utilization_percent` remains strictly **< 5% CPU** (below `5.0%`) across a continuous observation window of **14 ngày** (`14 consecutive days`, equivalent to 336+ hours or 14 daily rollups without interruption).
- **Non-Exempt Workload Status:** The asset is not flagged as an active disaster-recovery cold standby or regulated compliance enclave in asset metadata.
- **Verified Cost Attribution:** The asset's `instance_type` maps cleanly to an active hourly and monthly rate card in `cloud_pricing` (`USD` per month = `hourly_price * 730`), enabling transparent calculation of wasted monthly spend.

## 3. Mandatory Remediation Recommendations
Per **FinOps Foundation** operational best practices, whenever the FinOps AI analyzer (`plugin-finops-ai`) or scheduled audit detects a resource breaching the `< 5% CPU / 14 ngày` threshold, the system **must automatically generate an actionable recommendation** in `finops_recommendations`:
1. **Terminate / Decommission (`TERMINATE_IDLE`):** Recommended when average CPU is below `2.0%` over 14+ days and the resource exhibits zero meaningful interactive workload spikes, recovering `100%` of the monthly instance cost.
2. **Rightsize / Downsize (`RIGHTSIZE_DOWN`):** Recommended when CPU averages between `2.0%` and `5.0%` over 14 days (for example, migrating an underutilized `Standard_D13_v2` 8 vCPU instance down to `Standard_D12_v2` 4 vCPU or `Standard_B2s` 2 vCPU), preserving capacity headroom while cutting monthly cost by `50%` or more.

## 4. Approval Workflow and Guardrails (Poka-yoke)
No production workload is terminated blindly without human-in-the-loop verification. Every FinOps recommendation passes through the H-P-D-I (Human-in-the-loop, Policy-driven, Data-backed, Immutable) review loop: FinOps analysts or Department Leads review the AI-generated rationale grounded in this policy before executing resource reclamation or sandbox TTL expiration.
