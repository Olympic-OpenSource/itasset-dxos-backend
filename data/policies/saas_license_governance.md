<!-- SPDX-License-Identifier: Apache-2.0 -->
# SaaS License Optimization & Reclamation Policy

## 1. Objective and Governance Context
Software-as-a-Service (SaaS) subscriptions frequently represent a high, recurring operational cost per user (`monthly_cost_per_user`) across engineering, product, and design teams. Guided by **FinOps Foundation** SaaS optimization principles and **NIST SP 800-53 AC-2** least-privilege account hygiene, this policy mandates continuous tracking and automated reclamation of unused paid seats (`saas_catalog.csv`).

## 2. 30-Day Inactivity Reclamation Rule (`SaaS 30 ngày`)
To prevent silent license sprawl on high-cost commercial tiers such as GitHub Enterprise (`$21/user/month`), Figma Enterprise (`$75/user/month`), Jira Software Premium (`$15/user/month`), or GitLab Premium (`$29/user/month`), the organization enforces a strict **30-day inactivity rule**:
- **Continuous Usage Monitoring:** Identity provider (Keycloak SAML/OIDC) sign-in logs and application audit timestamps are evaluated daily for all assigned SaaS seats.
- **Automated Notification at Day 21:** If a license holder records zero authentication or activity events for 21 consecutive days, n8n workflow `02_dxos_alert_dispatcher` sends an automated confirmation prompt to the user and their Department Lead.
- **Mandatory Automated Reclamation at Day 30:** If there is **no login activity within 30 days** (`SaaS 30 ngày` without authentication), the platform automatically revokes or downgrades the paid seat back to the shared license pool and updates the asset status to `REVOKED` (or `AVAILABLE` for seat reassignment).

## 3. High-Cost License Approval Controls (Poka-yoke)
Requests for high-cost SaaS licenses exceeding `$15.00/user/month` require documented business justification and explicit Department Lead approval prior to provisioning. When an employee is offboarded (`hr.employee.offboarded`), all assigned SaaS seats must be reclaimed immediately alongside compute credentials, bypassing the 30-day grace window to eliminate both security exposure and recurring billing waste.

## 4. Reporting and Financial Accountability
Monthly FinOps summaries aggregate reclaimed SaaS seats by department, quantifying actual realized savings (`estimated_monthly_savings`) from `saas_catalog.csv` unit rates and highlighting opportunities to downgrade Enterprise seats to Viewer/Free tiers where read-only access suffices.
