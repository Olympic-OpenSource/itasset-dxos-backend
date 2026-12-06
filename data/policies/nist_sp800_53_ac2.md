<!-- SPDX-License-Identifier: Apache-2.0 -->
# Account Management & Offboarding Policy (NIST SP 800-53 AC-2)

## 1. Purpose and Regulatory Mapping
This policy defines mandatory identity lifecycle, access revocation, and IT asset reclamation rules for the ITAsset & FinOps DX-OS platform. All controls are grounded directly in **NIST SP 800-53 Rev. 5, Control AC-2 (Account Management)** and mapped to **ISO/IEC 27001 A.9.2.6 (Removal or adjustment of access rights)** to satisfy enterprise audit and zero-trust governance requirements.

## 2. Core Account Management Requirements (NIST SP 800-53 AC-2)
Under **NIST SP 800-53 AC-2**, the organization must establish clear conditions for group and role membership, specify authorized users of information systems, assign appropriate access privileges, and monitor account usage continuously. Specifically:
- **AC-2(1) Automated System Account Management:** Automated IAM workflows (`plugin-iam-lifecycle` integrated with Keycloak) must support account creation, modification, disabling, and termination with full audit traceability.
- **AC-2(3) Disable Accounts:** Temporary, emergency, or inactive accounts must be automatically disabled after a defined period of inactivity or immediately upon employment termination.
- **AC-2(4) Automated Audit Actions:** Every account enablement, role modification, and revocation event must be written to an immutable append-only audit ledger (`asset_audit_trail` protected by SHA-256 hash chaining).

## 3. Immediate Offboarding Kill-Switch & ISO/IEC 27001 A.9.2.6
In alignment with **ISO/IEC 27001 A.9.2.6**, access rights of all employees, contractors, and third-party users to information and processing facilities must be removed immediately upon termination of employment, contract, or agreement:
1. When HR or an IT Administrator triggers an employee offboarding event (`hr.employee.offboarded`), the platform must revoke active OAuth2/OIDC sessions in Keycloak and set `enabled = false` immediately.
2. In PostgreSQL, the corresponding user record must transition to `is_active = false`, preventing any new API token issuance or asset request creation.
3. All active compute sandboxes, cloud virtual machines, and SaaS seats assigned to the offboarded user must immediately transition to `ORPHANED` status (or be quarantined/reclaimed) and generate an alert via n8n (`02_dxos_alert_dispatcher`) for Operations and FinOps review.

## 4. Audit Verification and Compliance Exceptions
Security and compliance auditors periodically verify adherence by inspecting `GET /api/v1/audit/verify` and confirming that zero offboarded identities retain active sessions or unmanaged cloud spend. Exceptions are prohibited unless approved in writing by the Chief Information Security Officer (CISO) with a strict expiration timestamp.
