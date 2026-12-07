<!-- SPDX-License-Identifier: Apache-2.0 -->

# Changelog

Tất cả các thay đổi đáng chú ý của kho lưu trữ **`itasset-dxos-backend`** (Lớp 3 — Domain API, Plugins & Dữ liệu mở trong hệ sinh thái **ITAsset & FinOps DX-OS — OLP PMNM 2026**) được ghi nhận theo chuẩn [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) và [Semantic Versioning](https://semver.org/).

## [1.1.0] - 2026-12-07

### Added & Fixed
- **Bộ lọc tài sản cá nhân (`?mine=true`):** Bổ sung tham số tùy chọn `mine: bool = False` cho `GET /api/v1/assets` giúp vai trò `Lead`, `IT_Admin`, `FinOps` lọc nhanh tài sản gán trực tiếp cho bản thân (`assigned_to == current_user.user_id`), giữ nguyên 100% tương thích ngược `v1.0.0` và chính sách RLS của `Staff`.
- **Plugin Hóa đơn FinOps QĐ 1450/QĐ-TCT & Poka-yoke (`plugins/invoice_compliance/`):**
  - Rào chắn Poka-yoke (HTTP 422): kiểm tra MST (10/13 số), thuế suất GTGT (`10%/8%/5%/0%/KCT`), chặn tài sản `ORPHANED`, Shadow IT chưa gán chủ và đơn `PENDING` chưa duyệt.
  - Xuất XML chuẩn QĐ 1450/QĐ-TCT (`POST /api/v1/invoices/export-xml`) kèm đọc số tiền bằng chữ tiếng Việt và Audit Trail SHA-256 (`INVOICE_QD1450_GENERATED`).
  - Xuất PDF tiếng Việt Unicode (`ReportLab` + `fonts-dejavu-core`) đẩy lên MinIO bucket `invoices` và ký Presigned URL theo `MINIO_PUBLIC_ENDPOINT` (`localhost:9000` ở local) để trình duyệt mở/tải trực tiếp.
- **Tài liệu & Kiểm thử:** Bổ sung `THIRD_PARTY_LICENSES.md`, `tests/test_assets_mine_filter.py` và `tests/test_invoice_compliance.py` (`79/79` pytest PASS).

## [1.0.0] - 2026-12-06

### Added & Changed
- **FastAPI Domain API & 3 Plugins chuyên trách:** `itasset-backend` (`:8000`), `plugin-iam-lifecycle` (`:8001`), `plugin-infra-provisioner` (`:8002`) và `plugin-finops-ai` (`:8003`).
- **Kiểm soát Poka-yoke & Báo giá Sandbox:** Chặn yêu cầu vi phạm (`HTTP 422`: `ttl_days` ngoài `(0, 14]`, `cpu` ngoài `(0, 4]`, `memory_mb` ngoài `(0, 4096]`, `reason < 5` ký tự hoặc vượt ngân sách phòng ban); tính báo giá thời gian thực từ `cloud_pricing` qua `GET /api/v1/sandbox/quote` và số liệu tổng quan theo vai trò qua `GET /api/v1/dashboard/summary`.
- **Phê duyệt, Cấp phát Sandbox & Kill-switch Offboarding:** Phê duyệt đơn theo RBAC (`Lead`, `IT_Admin`), cấp phát & quét thu hồi container Docker theo TTL, kích hoạt Kill-switch Offboarding (`POST /api/v1/hr/offboard/{user_id}`) khóa phiên Keycloak và chuyển tài sản sang `ORPHANED`, kèm kiểm chứng chuỗi băm SHA-256 tại `GET /api/v1/audit/verify`.
- **FinOps AI cắm nóng (`profile: plugin-finops`) & Chatbot RBAC:** Tích hợp Qdrant Vector DB + FastEmbed + Ollama (`qwen2.5:1.5b`) / Groq LLM (`openai/gpt-oss-120b`) với bộ lọc PII (`sanitize_output`) và xuất CSV khuyến nghị `OPEN` (`/api/v1/finops/recommendations/export`).
- **Dữ liệu mở, Kiểm thử & CI/CD:** Bộ dữ liệu mở chuẩn hóa (`data/processed/`, 6 tài liệu quy chế `data/policies/`, `DATA_LICENSES.md`), `scripts/seed_data.py`, `scripts/ingest_policies.py`, `scripts/audit_nv18_csv.py`, GitHub Actions CI (`Gitleaks`, `check_spdx.sh`, `pytest -v`, Docker Buildx smoke check) và chuẩn hóa `README.md`.
