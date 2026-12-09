<!-- SPDX-License-Identifier: Apache-2.0 -->

# Changelog

Tất cả các thay đổi đáng chú ý của kho lưu trữ **`itasset-dxos-backend`** (Lớp 3 — Domain API, Plugins & Dữ liệu mở trong hệ sinh thái **ITAsset & FinOps DX-OS — OLP PMNM 2026**) được ghi nhận theo chuẩn [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) và [Semantic Versioning](https://semver.org/).

## [1.2.0] - 2026-12-09

### Security Hardening (P0-1..P0-4 & P1-1..P1-4)
- **Xác thực độc lập JWT RS256 & Fail-closed DB (`app/auth.py`):** Xác minh chữ ký RS256 qua Keycloak JWKS (`PyJWKClient` + `cryptography==44.0.1`), chặn tuyệt đối `alg=none`/HS256/issuer lạ (`401`) và từ chối (`403`) tài khoản chưa đăng ký hoặc đã offboard trong PostgreSQL.
- **Token riêng từng Plugin & Docker Socket Proxy (`docker-compose.yml`, `plugins/*`):** Tách token xác thực theo từng service (`IAM_WEBHOOK_SECRET`, `IAM_INTERNAL_TOKEN`, `PROVISIONER_WEBHOOK_SECRET`, `PROVISIONER_INTERNAL_TOKEN`, `PROVISIONER_ADMIN_TOKEN`, `FINOPS_INTERNAL_TOKEN`), chống replay `event_id` ở IAM, khóa `force_all_expired=true`, gỡ mount raw `/var/run/docker.sock` thay bằng `tecnativa/docker-socket-proxy:0.3.0` trên mạng `docker-control-net` (`internal: true`, `EXEC=0, VOLUMES=0, SWARM=0`), cách ly sandbox sang `dxos-sandbox-net` với `cap_drop=["ALL"]`, `no-new-privileges:true`, `read_only=True`, `pids_limit=64`, non-root `101:101`.
- **FinOps AI chính xác & Saga đối soát (`plugins/finops-ai/main.py`, `app/main.py`):** Lọc telemetry chặt theo `NOW() - 14 days` kèm độ mới `<= 48h`, độ phủ `>= 14` ngày và chặn máy chủ mới tăng tải 24h (`seed_data.py` tự động tịnh tiến mốc telemetry về ngày hiện tại); RAG Qdrant không bịa trích dẫn khi offline (`rag_verified=false`); triển khai Saga đối soát cho `POST /api/v1/finops/execute/{rec_id}` gọi `POST /webhooks/reclaim-sandbox` idempotent trước khi ghi DB; `/health` & `/ready` trả `HTTP 503` khi PostgreSQL mất kết nối (tách `/livez`).

### Added — 4 Nguyên lý kỹ thuật DX-OS (`app/routers/dxos_principles.py`)
- **(i) Cold Lakehouse:** `POST /api/v1/datalake/archive` & `GET /api/v1/datalake/archives` đóng băng lịch sử `telemetry_metrics` & `asset_audit_trail` thành `.jsonl.gz` + `manifest.json` (SHA-256) đẩy lên MinIO bucket `datalake-cold`.
- **(ii) IT/OT Digital Twin (ETSI NGSI-LD 1.8):** `GET /ngsi-ld/v1/entities`, `GET /ngsi-ld/v1/entities/{entity_id}` (`application/ld+json`) & `POST /ngsi-ld/v1/telemetry/ingest`.
- **(iii) Data Governance & OpenLineage:** `GET /api/v1/governance/lineage` trả đồ thị phả hệ OpenLineage 2.0 + chỉ số chất lượng dữ liệu thời gian thực.
- **(iv) Malware Quarantine:** `POST /api/v1/security/scan-file` tích hợp ClamAV `INSTREAM` (TCP 3310) + lớp chặn tức thì chữ ký EICAR và tệp thực thi giả mạo (`HTTP 422`).
- **Kiểm thử tự động:** Bổ sung `tests/test_security_hardening_p0_p1.py` và `tests/test_dxos_four_principles.py` — nâng tổng số kiểm thử Backend lên **162/162 PASS**.

## [1.1.0] - 2026-12-08

### Added & Changed
- **Metabase Signed Embedding (`app/routers/analytics_embed.py`):** Bổ sung endpoint `GET /api/v1/analytics/embedded-url` ký JWT HS256 (`exp = 600s`) bằng `METABASE_EMBEDDING_SECRET`, khóa phạm vi phòng ban cho vai trò `Lead` và chặn `Staff` (`403`), kèm `tests/test_analytics_embed.py` và hướng dẫn `docs/METABASE_SIGNED_EMBEDDING_SETUP.md`.
- **Bộ lọc tài sản cá nhân (`?mine=true`):** Bổ sung tham số tùy chọn `mine: bool = False` cho `GET /api/v1/assets` giúp `Lead`, `IT_Admin`, `FinOps` lọc nhanh tài sản gán trực tiếp cho bản thân (`assigned_to == current_user.user_id`), giữ nguyên 100% tương thích ngược `v1.0.0` và RLS của `Staff`.
- **Plugin Hóa đơn FinOps QĐ 1450/QĐ-TCT & Poka-yoke (`plugins/invoice_compliance/`):**
  - Rào chắn Poka-yoke (HTTP 422): kiểm tra MST 10/13 số, thuế suất (`10%/8%/5%/0%/KCT`), chặn tài sản `ORPHANED`, Shadow IT chưa gán chủ và đơn `PENDING` chưa duyệt.
  - Xuất XML chuẩn QĐ 1450/QĐ-TCT (`POST /api/v1/invoices/export-xml`) kèm đọc số tiền bằng chữ tiếng Việt và hash nội dung SHA-256 tất định.
  - Xuất PDF tiếng Việt Unicode (`ReportLab` + `fonts-dejavu-core` hệ thống tuân thủ PoF-05), đẩy MinIO bucket `invoices` và ký Presigned URL 2h theo `MINIO_PUBLIC_ENDPOINT`.
  - Ghi rõ trạng thái trung thực `signature_status = "UNSIGNED"` (`CHƯA KÝ SỐ`) và hiển thị `"Ban Quản trị FinOps / Toàn hệ thống"` cho bảng kê tổng toàn hệ thống.
- **Chatbot FinOps AI (`app/chatbot.py` — PR #23):** Nâng cấp luồng Groq thành tool-calling agent (`query_itasset_data`, `search_policies`) với kiểm tra RBAC lại phía server trên từng lượt gọi tool, hỗ trợ câu hỏi nối tiếp theo ngữ cảnh hội thoại và nhận diện câu hỏi tiếng Việt không dấu.
- **Tuân thủ Mã nguồn mở & Kiểm thử:** Bổ sung `THIRD_PARTY_LICENSES.md` (`PyJWT`, `reportlab`, `minio`), gỡ 2 tệp font nhị phân `.ttf` khỏi Git chuyển sang `fonts-dejavu-core` trong `Dockerfile`, mở rộng `tests/test_assets_mine_filter.py`, `tests/test_invoice_compliance.py`, `tests/test_analytics_embed.py` và `tests/test_chatbot_groq_agent.py` (**143/143** test PASS, **44/44** tệp đạt chuẩn SPDX Apache-2.0).

## [1.0.0] - 2026-12-06

### Added & Changed
- **FastAPI Domain API & 3 Plugins chuyên trách:** `itasset-backend` (`:8000`), `plugin-iam-lifecycle` (`:8001`), `plugin-infra-provisioner` (`:8002`) và `plugin-finops-ai` (`:8003`).
- **Kiểm soát Poka-yoke & Báo giá Sandbox:** Chặn yêu cầu vi phạm (`HTTP 422`: `ttl_days` ngoài `(0, 14]`, `cpu` ngoài `(0, 4]`, `memory_mb` ngoài `(0, 4096]`, `reason < 5` ký tự hoặc vượt ngân sách phòng ban); tính báo giá thời gian thực từ `cloud_pricing` qua `GET /api/v1/sandbox/quote` và số liệu tổng quan theo vai trò qua `GET /api/v1/dashboard/summary`.
- **Phê duyệt, Cấp phát Sandbox & Kill-switch Offboarding:** Phê duyệt đơn theo RBAC (`Lead`, `IT_Admin`), cấp phát & quét thu hồi container Docker theo TTL, kích hoạt Kill-switch Offboarding (`POST /api/v1/hr/offboard/{user_id}`) khóa phiên Keycloak và chuyển tài sản sang `ORPHANED`, kèm kiểm chứng chuỗi băm SHA-256 tại `GET /api/v1/audit/verify`.
- **FinOps AI cắm nóng (`profile: plugin-finops`) & Chatbot RBAC:** Tích hợp Qdrant Vector DB + FastEmbed + Ollama (`qwen2.5:1.5b`) / Groq LLM (`openai/gpt-oss-120b`) với bộ lọc PII (`sanitize_output`) và xuất CSV khuyến nghị `OPEN` (`/api/v1/finops/recommendations/export`).
- **Dữ liệu mở, Kiểm thử & CI/CD:** Bộ dữ liệu mở chuẩn hóa (`data/processed/`, 6 tài liệu quy chế `data/policies/`, `DATA_LICENSES.md`), `scripts/seed_data.py`, `scripts/ingest_policies.py`, `scripts/audit_nv18_csv.py`, GitHub Actions CI (`Gitleaks`, `check_spdx.sh`, `pytest -v`, Docker Buildx smoke check) và chuẩn hóa `README.md`.
