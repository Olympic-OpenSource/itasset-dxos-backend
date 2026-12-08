<!-- SPDX-License-Identifier: Apache-2.0 -->

# itasset-dxos-backend — Lớp 3: Nghiệp vụ Miền, Plugins & Dữ liệu Mở

[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115.6-009688.svg)](#2-kiến-trúc--công-nghệ-sử-dụng)
[![Backend CI](https://img.shields.io/badge/CI-GitHub%20Actions-16a34a.svg)](#45-kiểm-thử--kiểm-định-ci-cục-bộ)

## 1. Tổng quan & Vai trò nghiệp vụ

`itasset-dxos-backend` là **Lớp 3 (Domain Backend, Plugins & Open Datasets)** trong kiến trúc 3 tầng của hệ thống **ITAsset & FinOps DX-OS** (OLP PMNM 2026). Kho lưu trữ này tách biệt hoàn toàn logic nghiệp vụ khỏi hạ tầng lõi (`itasset-dxos-core`) và giao diện người dùng (`itasset-dxos-frontend`), chịu trách nhiệm xử lý các bài toán vận hành thực tế:

| Bài toán nghiệp vụ | Cơ chế hiện thực trên nhánh `main` |
| :--- | :--- |
| **Vòng đời tài sản CNTT (ITAM)** | Quản lý tài sản (`assets`), yêu cầu cấp phát/gia hạn (`asset_requests`), trạng thái TTL (`NONE`, `ACTIVE`, `EXPIRING` < 2 ngày, `EXPIRED`) và phê duyệt đa cấp (`Lead`, `IT_Admin`). |
| **Kiểm soát sai sót thao tác (Poka-yoke)** | Chặn tại API `POST /api/v1/requests` với mã `HTTP 422` khi vượt ngưỡng `ttl_days` ngoài `(0, 14]`, `spec.cpu` ngoài `(0, 4]` vCPU, `spec.memory_mb` ngoài `(0, 4096]` MB, lý do `< 5` ký tự hoặc vượt hạn mức ngân sách phòng ban; cung cấp báo giá trực tiếp từ bảng `cloud_pricing` qua `GET /api/v1/sandbox/quote`. |
| **Truy vết chống chối bỏ (Immutable Audit Trail)** | Ghi nhận mọi thao tác nghiệp vụ vào bảng `asset_audit_trail` (băm chuỗi SHA-256 ở PostgreSQL) và cung cấp endpoint kiểm chứng toàn vẹn chuỗi băm gốc qua `GET /api/v1/audit/verify`. |
| **Phân quyền dữ liệu theo đơn vị (RLS & RBAC)** | Giải mã JWT Bearer (đã xác thực JWKS tại APISIX), ánh xạ `users`, kiểm tra vai trò (`Staff`, `Lead`, `IT_Admin`, `FinOps`) và nạp session GUC (`app.current_role`, `app.current_department_id`) trên mọi giao dịch PostgreSQL qua role `app_user`. |
| **Thu hồi định danh & hạ tầng tự động (IAM & Infra Plugins)** | `plugin-iam-lifecycle` (`:8001`) khóa tài khoản và hủy phiên Keycloak Admin REST, gọi API nội bộ gắn cờ `ORPHANED` cho tài sản khi nhân sự nghỉ việc; `plugin-infra-provisioner` (`:8002`) cấp phát container sandbox qua Docker SDK và quét thu hồi khi hết hạn TTL (`SWEEP_INTERVAL_SECONDS=60`). |
| **Phân tích chi phí & FinOps AI cắm nóng** | Profile Docker tùy chọn `plugin-finops` (`plugin-finops-ai` `:8003`, `qdrant` `:6333`, `ollama` `:11434`) phát hiện máy ảo nhàn rỗi (`AVG(cpu_utilization_percent) < 5%` trong `>= 14` ngày) và bản quyền SaaS không đăng nhập `> 30` ngày, đối chiếu quy chế RAG (Qdrant) và chờ xác nhận thu hồi thủ công (*Human-in-the-Loop*). Khi tắt profile này, Backend vẫn hoạt động bình thường với fallback trả `online: false`. |
| **Trợ lý hỏi đáp kiểm soát RBAC & PII** | `app/chatbot.py` phục vụ `POST /api/v1/chatbot/ask` và `POST /api/v1/finops/chat` (dùng Groq API hoặc Ollama cục bộ, có fallback xác định khi offline), kiểm soát phạm vi dữ liệu theo vai trò và lọc thông tin nhạy cảm (`sanitize_output`). |

### Vị trí trong hệ sinh thái

| Lớp | Repository | Vai trò |
| :--- | :--- | :--- |
| Lớp 1 | [`itasset-dxos-core`](https://github.com/Olympic-OpenSource/itasset-dxos-core) | Hạ tầng lõi: PostgreSQL 16 (RLS + SHA-256), Keycloak 25, APISIX 3.9, MinIO, n8n trên mạng `dxos-net` |
| Lớp 2 | [`itasset-dxos-frontend`](https://github.com/Olympic-OpenSource/itasset-dxos-frontend) | Cổng web H-P-D-I (React 19), Metabase BI và mẫu bot phê duyệt Telegram |
| Lớp 3 | **`itasset-dxos-backend`** (kho này) | Domain API FastAPI, 3 microservice plugin, bộ dữ liệu mở `/data/` và kịch bản nạp dữ liệu |
| Tài liệu | [`itasset-document`](https://github.com/Olympic-OpenSource/itasset-document) | Cổng tài liệu kỹ thuật MkDocs (GitHub Pages) |

---

## 2. Kiến trúc & Công nghệ sử dụng

### 2.1. Danh mục dịch vụ (`docker-compose.yml`)

Tất cả container gắn vào mạng Docker ngoài `dxos-net` (`external: true`, do `itasset-dxos-core` khởi tạo).

| Service | Container | Image / Build | Profile | Cổng host | RAM tối đa | Chức năng chính |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `itasset-backend` | `itasset-backend` | Build `./Dockerfile` (`python:3.12-slim`) | mặc định | `8000` | `512M` | Domain REST API (`/api/v1/*`, `/health`), Poka-yoke, Audit Writer, Analytics, Chatbot |
| `plugin-iam-lifecycle` | `itasset-plugin-iam-lifecycle` | Build `./plugins/iam-lifecycle/Dockerfile` (`python:3.12-slim`) | mặc định | `8001` | `256M` | `POST /webhooks/hr-offboard`: khóa & đăng xuất Keycloak, gọi API nội bộ gắn cờ `ORPHANED` |
| `plugin-infra-provisioner` | `itasset-plugin-infra-provisioner` | Build `./plugins/infra-provisioner/Dockerfile` (`python:3.12-slim`) | mặc định | `8002` | `256M` | `POST /webhooks/provision-approved`, `POST /jobs/sweep-expired`: quản lý sandbox qua `/var/run/docker.sock` (`SANDBOX_IMAGE=nginx:alpine`) |
| `qdrant` | `itasset-qdrant` | `qdrant/qdrant:v1.13.4` | `plugin-finops` | `6333` | `512M` | Cơ sở dữ liệu vector lưu collection `itasset_policies` (volume `qdrant_data`) |
| `ollama` | `itasset-ollama` | `ollama/ollama:0.5.13` | `plugin-finops` | `11434` | `2560M` | Runtime LLM cục bộ (`OLLAMA_MODEL=qwen2.5:1.5b`, volume `ollama_data`) |
| `plugin-finops-ai` | `itasset-plugin-finops-ai` | Build `./plugins/finops-ai/Dockerfile` (`python:3.12-slim`) | `plugin-finops` | `8003` | `1024M` | `POST /analyze`: quét Zombie VM / Unused SaaS, nhúng `BAAI/bge-small-en-v1.5` (FastEmbed), truy vấn Qdrant RAG & Ollama |

### 2.2. Thư viện chính (khớp `requirements.txt` và `plugins/*/requirements.txt`)

| Nhóm | Gói & Phiên bản đã ghim |
| :--- | :--- |
| Backend Core (`requirements.txt`) | `fastapi==0.115.6`, `uvicorn[standard]==0.32.1`, `pydantic==2.10.3`, `psycopg[binary]==3.2.3`, `httpx==0.28.1`, `PyJWT==2.10.1`, `reportlab==4.5.1`, `minio==7.2.15` |
| Plugin IAM Lifecycle | `fastapi==0.115.6`, `uvicorn[standard]==0.32.1`, `pydantic==2.10.3`, `httpx==0.28.1` |
| Plugin Infra Provisioner | `fastapi==0.115.6`, `uvicorn[standard]==0.32.1`, `pydantic==2.10.3`, `httpx==0.28.1`, `docker==7.1.0` |
| Plugin FinOps AI | Bộ Core + `qdrant-client==1.13.3`, `fastembed==0.6.0` |
| Kịch bản nạp dữ liệu (`scripts/requirements.txt`) | Kế thừa `../requirements.txt` + `faker==33.1.0`, `minio==7.2.15`, `qdrant-client==1.13.3`, `fastembed==0.6.0` |

### 2.3. Danh mục API hiện thực (`app/main.py`, `app/chatbot.py`)

Mọi endpoint công khai đều đi qua APISIX (`:9080`) với xác thực JWT Bearer (ngoại trừ `GET /health`). Các endpoint `/api/v1/internal/*` bị APISIX chặn `403` từ bên ngoài và chỉ cho phép gọi nội bộ trong `dxos-net` kèm header `X-Internal-Token`.

| Phân hệ | Endpoint | Quyền truy cập | Chức năng |
| :--- | :--- | :--- | :--- |
| Hệ thống | `GET /health` | Công khai | Healthcheck của dịch vụ Backend |
| Tài sản (ITAM) | `GET /api/v1/assets` *(hỗ trợ `?mine=true`)* | Đã đăng nhập | Danh sách tài sản kèm nhãn TTL; tham số tùy chọn `mine=true` lọc riêng tài sản gán cho người gọi (`assigned_to == user_id`) mà vẫn giữ nguyên RLS cho `Staff` |
| Tài sản (ITAM) | `POST /api/v1/assets` | `IT_Admin` | Khởi tạo tài sản trực tiếp và ghi sổ cái SHA-256 |
| Nhân sự | `GET /api/v1/users` | Đã đăng nhập | Danh bạ nhân sự theo phạm vi vai trò |
| Yêu cầu & Báo giá | `GET /api/v1/requests`, `POST /api/v1/requests` | Đã đăng nhập (có bản ghi `users`) | Xem lịch sử đơn; tạo yêu cầu cấp phát/gia hạn sandbox hoặc SaaS (chặn Poka-yoke `422` & ngân sách) |
| Yêu cầu & Báo giá | `GET /api/v1/sandbox/quote` | Đã đăng nhập | Tính báo giá sandbox theo `cpu`, `memory_mb`, `ttl_days` từ bảng `cloud_pricing` |
| Tổng quan | `GET /api/v1/dashboard/summary` | Đã đăng nhập | Số liệu tổng quan theo vai trò (ngân sách, tiết kiệm, hạn dùng) |
| Phê duyệt | `POST /api/v1/requests/{request_id}/decision` | `Lead`, `IT_Admin` | Phê duyệt/từ chối đơn và phát sự kiện cấp phát (`n8n` hoặc dispatch trực tiếp) |
| Offboarding | `POST /api/v1/hr/offboard/{user_id}` | `IT_Admin` | Khởi tạo quy trình thu hồi định danh & tài sản cho nhân sự nghỉ việc |
| Kiểm toán | `GET /api/v1/audit/trail`, `GET /api/v1/audit/verify` | Đã đăng nhập | Tra cứu sổ cái `asset_audit_trail` và kiểm chứng chuỗi băm SHA-256 bằng SQL gốc |
| Phân tích chi phí | `GET /api/v1/analytics/costs/summary`, `GET /api/v1/analytics/embedded-url`, `GET /api/v1/analytics/metabase/embed` (tương thích v1.0) | Keycloak. URL nhúng mới dành cho FinOps, IT_Admin và Lead có phạm vi phòng ban | Tổng hợp chi phí đa tiền tệ, Shadow IT và cấp URL nhúng Metabase ký HS256 |
| FinOps AI | `GET /api/v1/finops/status`, `GET /api/v1/finops/recommendations` | Đã đăng nhập | Trạng thái kết nối plugin FinOps AI và danh sách khuyến nghị tiết kiệm |
| FinOps AI | `GET /api/v1/finops/recommendations/export` | `FinOps`, `IT_Admin` | Xuất CSV toàn bộ khuyến nghị đang ở trạng thái `OPEN` |
| FinOps AI | `POST /api/v1/finops/scan`, `POST /api/v1/finops/execute/{rec_id}` | `FinOps`, `IT_Admin` | Gọi `plugin-finops-ai` (`/analyze`, trả `503` nếu offline); thực thi thu hồi 1 chạm có ghi sổ cái |
| Hóa đơn FinOps QĐ 1450 | `POST /api/v1/invoices/validate`<br>`POST /api/v1/invoices/export-xml`<br>`POST /api/v1/invoices/generate-pdf` | `FinOps`, `IT_Admin`, `Lead` (theo phòng ban) | Kiểm tra Poka-yoke (`HTTP 422`: MST, thuế suất, tài sản `ORPHANED`, đơn `PENDING`), xuất XML QĐ 1450 kèm SHA-256 & đọc số tiền bằng chữ tiếng Việt, xuất PDF Unicode (`fonts-dejavu-core`) lên MinIO bucket `invoices` trả Presigned URL 2 giờ (`signature_status: "UNSIGNED"`) |
| Trợ lý AI | `GET /api/v1/chatbot/capabilities`, `POST /api/v1/chatbot/ask`, `POST /api/v1/finops/chat` | Theo RBAC trong `chatbot.py` | Hỏi đáp quy chế và FinOps (Groq tool-calling agent có RBAC server-side / Ollama / fallback xác định, hỗ trợ tiếng Việt không dấu & lọc PII) |
| Nội bộ (Internal) | `POST /api/v1/internal/requests/{request_id}/decision`<br>`POST /api/v1/internal/users/{user_id}/orphan-assets`<br>`PATCH /api/v1/internal/assets/{asset_id}/provisioned`<br>`PATCH /api/v1/internal/assets/{asset_id}/revoked` | `X-Internal-Token` (chặn ở APISIX) | Callback nội bộ từ n8n/Telegram và các plugin IAM/Infra để cập nhật trạng thái và ghi sổ cái |

---

## 3. Cấu trúc thư mục

```text
itasset-dxos-backend/
├── .github/
│   ├── CODEOWNERS
│   └── workflows/ci.yml              # Backend CI: Gitleaks, SPDX, NV-18 CSV Audit, pytest, Docker Buildx
├── app/
│   ├── main.py                       # FastAPI endpoints, bộ lọc ?mine=true, Poka-yoke, ghi sổ cái & điều phối sự kiện
│   ├── auth.py                       # Giải mã JWT Bearer, ánh xạ bảng users, nạp RLS session GUCs
│   ├── analytics.py                  # Tổng hợp chi phí theo phòng ban/tiền tệ & hỗ trợ Metabase embed
│   ├── routers/
│   │   └── analytics_embed.py        # GET /api/v1/analytics/embedded-url (JWT HS256 600s, RBAC theo phòng ban)
│   ├── chatbot.py                    # Trợ lý FinOps & quy chế (Groq tool-calling agent/Ollama/fallback), RBAC & lọc PII
│   ├── finops_csv.py                 # Định dạng xuất CSV khuyến nghị FinOps OPEN
│   ├── pricing.py                    # Định giá sandbox từ dữ liệu cloud_pricing
│   └── ttl.py                        # Tính nhãn trạng thái hạn dùng TTL (NONE/ACTIVE/EXPIRING/EXPIRED)
├── data/
│   ├── DATA_LICENSES.md              # Hồ sơ nguồn gốc & giấy phép dữ liệu mở
│   ├── raw/                          # Mẫu dữ liệu thô (Azure VM table, Vantage EC2 JSON)
│   ├── processed/                    # Dữ liệu chuẩn hóa (cloud_pricing.csv, server_traces_sample.csv, saas_catalog.csv)
│   └── policies/                     # 6 tài liệu quy chế Markdown cho kho RAG (ISO 27001, NIST AC-2, FinOps, Shadow IT)
├── docs/
│   ├── ANALYTICS_BACKEND_CONTRACT.md # Hợp đồng API Analytics & Metabase Embed
│   ├── CHATBOT_API.md                # Đặc tả API Chatbot RBAC & Sanitization
│   ├── METABASE_SIGNED_EMBEDDING_SETUP.md # Hướng dẫn cấu hình Metabase Signed Embedding JWT
│   └── mock_responses.json           # Dữ liệu phản hồi mẫu tham chiếu cho Frontend
├── plugins/
│   ├── iam-lifecycle/                # Port 8001: Khóa Keycloak & gắn cờ ORPHANED
│   ├── infra-provisioner/            # Port 8002: Cấp phát & quét thu hồi container sandbox theo TTL
│   ├── finops-ai/                    # Port 8003: Phân tích lãng phí, Qdrant RAG & Ollama (profile plugin-finops)
│   └── invoice_compliance/           # Plugin hóa đơn FinOps QĐ 1450 (Poka-yoke 422, XML, PDF Unicode + MinIO)
├── scripts/
│   ├── fetch_and_prepare_open_data.py# Chuẩn hóa dữ liệu mở vào data/processed/
│   ├── seed_data.py                  # Nạp 5 phòng ban, 50 user (đồng bộ Keycloak), 100 VM, 5.892 telemetry, 2.797 pricing, 10 SaaS
│   ├── ingest_policies.py            # Tải 6 quy chế lên MinIO (bucket policies) & nhúng vector vào Qdrant
│   ├── audit_nv18_csv.py             # Kiểm định 5 cổng chất lượng dữ liệu mở & 0 PII
│   ├── check_spdx.sh                 # Kiểm tra header SPDX-License-Identifier: Apache-2.0
│   └── requirements.txt              # Phụ thuộc cho các script nạp & chuẩn bị dữ liệu
├── tests/
│   ├── test_api_poka_yoke.py         # Kiểm thử Poka-yoke 422, RBAC, internal token, fallback offline
│   ├── test_analytics_api.py         # Kiểm thử Analytics summary & Metabase signed embed
│   ├── test_analytics_embed.py       # Kiểm thử hợp đồng GET /api/v1/analytics/embedded-url, JWT 600s & RBAC
│   ├── test_assets_mine_filter.py    # Kiểm thử bộ lọc ?mine=true tương thích ngược và RLS
│   ├── test_chatbot_groq_agent.py    # Kiểm thử Groq tool-calling agent, RBAC per-tool & câu hỏi nối tiếp
│   ├── test_chatbot_ollama_guard.py  # Kiểm thử chống hallucination & từ chối sai khi chạy Ollama
│   ├── test_chatbot_rbac_sanitization.py # Kiểm thử phân quyền chatbot, tiếng Việt không dấu & lọc PII
│   ├── test_invoice_compliance.py    # Kiểm thử Poka-yoke 422, XML QĐ 1450, PDF Unicode & MinIO presigned URL
│   └── test_quote_dashboard_ttl.py   # Kiểm thử báo giá cloud_pricing, dashboard theo vai trò & TTL
├── .env.example                      # Biến môi trường mẫu
├── .gitleaks.toml                    # Cấu hình allowlist Gitleaks cho dữ liệu kiểm thử & placeholder
├── CHANGELOG.md                      # Lịch sử phiên bản (v1.0.0 -> v1.1.0)
├── Dockerfile                        # Image itasset-backend (python:3.12-slim + fonts-dejavu-core, cổng 8000)
├── docker-compose.yml                # Backend + 3 plugin + Qdrant & Ollama (profile plugin-finops)
├── pyproject.toml                    # Cấu hình pytest
├── requirements.txt                  # Phụ thuộc Python lõi
├── THIRD_PARTY_LICENSES.md           # Hồ sơ giấy phép phần mềm & thư viện bên thứ ba
├── LICENSE                           # Apache License 2.0
└── README.md
```

---

## 4. Hướng dẫn triển khai & Kiểm thử (Building From Source)

### 4.1. Điều kiện tiên quyết

- Kho `itasset-dxos-core` đã khởi chạy và tạo mạng Docker `dxos-net` (PostgreSQL, Keycloak, MinIO, n8n ở trạng thái `healthy`).
- Docker Engine `>= 24.0`, Docker Compose v2; Python `3.12` (khi chạy script nạp dữ liệu hoặc kiểm thử cục bộ).

### 4.2. Cấu hình `.env` và khởi chạy bằng Docker Compose

```bash
cp .env.example .env

# Khởi chạy cơ bản: itasset-backend (:8000), plugin-iam-lifecycle (:8001), plugin-infra-provisioner (:8002)
docker compose up -d --build

# Hoặc khởi chạy kèm cụm FinOps AI: thêm qdrant (:6333), ollama (:11434), plugin-finops-ai (:8003)
docker compose --profile plugin-finops up -d --build
```

> [!IMPORTANT]
> Khi chạy `docker compose up -d` riêng lẻ hoặc cùng `itasset-dxos-core/scripts/start-all.sh`, đảm bảo các giá trị `POSTGRES_APP_PASSWORD`, `KEYCLOAK_CLIENT_SECRET`, `KEYCLOAK_ADMIN_PASSWORD` và `INTERNAL_API_TOKEN` khớp với cấu hình của `itasset-dxos-core`.
> Điền `GROQ_API_KEY` trong `.env` để ưu tiên Groq. Giữ khóa ở backend.
> Để dùng Ollama khi Groq thiếu khóa hoặc gặp lỗi, chạy profile `plugin-finops`, tải model bằng `docker compose --profile plugin-finops exec ollama ollama pull qwen2.5:1.5b` và đặt `CHATBOT_USE_OLLAMA=true`. Chạy `docker compose up -d --no-deps itasset-backend` để nạp cấu hình.
> Ollama phân loại câu hỏi có dấu hiệu liên quan đến CNTT mà bộ luật chưa nhận diện được và có thể diễn đạt lại câu trả lời đối với ý định đã xác định. Backend lọc dữ liệu theo quyền tài khoản và dùng câu trả lời theo luật khi mô hình không khả dụng. Khi chạy trên domain, để backend gọi `http://ollama:11434` qua mạng Docker nội bộ.

Cấu hình Metabase, Keycloak và APISIX cho trang `/analytics` theo [hướng dẫn Signed Embedding](docs/METABASE_SIGNED_EMBEDDING_SETUP.md).

### 4.3. Nạp dữ liệu mở & đồng bộ tài khoản vào PostgreSQL + Keycloak

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate | Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r scripts/requirements.txt

# Lưu ý: khi chạy script từ máy host, đặt POSTGRES_HOST=localhost và KEYCLOAK_URL=http://localhost:8080
python scripts/seed_data.py

# Nạp 6 quy chế vào MinIO và Qdrant (khi bật profile plugin-finops)
python scripts/ingest_policies.py
```

Nếu bật `ollama` cục bộ lần đầu, tải mô hình mặc định cho FinOps AI:

```bash
docker exec itasset-ollama ollama pull qwen2.5:1.5b
```

### 4.4. Kiểm tra Healthcheck xác nhận hệ thống hoạt động

```bash
docker compose --profile plugin-finops ps

curl -fsS http://localhost:8000/health   # itasset-backend
curl -fsS http://localhost:8001/health   # plugin-iam-lifecycle
curl -fsS http://localhost:8002/health   # plugin-infra-provisioner
curl -fsS http://localhost:8003/health   # plugin-finops-ai (khi bật profile plugin-finops)
curl -fsS http://localhost:6333/readyz   # qdrant (khi bật profile plugin-finops)
```

### 4.5. Hóa đơn & Bảng kê FinOps (plugin `invoice_compliance`)

Ba endpoint (vai trò FinOps, IT_Admin; Lead chỉ trong phòng ban của mình):

| Endpoint | Kết quả |
|---|---|
| `POST /api/v1/invoices/validate` | Chạy Poka-yoke (MST, thuế suất, tài sản ORPHANED, đơn PENDING) và trả bản xem trước; vi phạm trả HTTP 422 `POKA_YOKE_FAILED` kèm danh sách lỗi. Không ghi DB. |
| `POST /api/v1/invoices/export-xml` | Tệp XML theo cấu trúc QĐ 1450/QĐ-TCT; ghi `asset_audit_trail` sau khi tạo thành công. |
| `POST /api/v1/invoices/generate-pdf` | PDF tiếng Việt (phông DejaVu đi kèm) lưu vào bucket MinIO `invoices`, trả presigned URL hết hạn sau 2 giờ; ghi audit sau khi upload thành công. |

Biến môi trường cần đặt trong `.env` (không có giá trị mặc định cho thông tin đăng nhập):

```bash
MINIO_ENDPOINT=http://minio:9000            # địa chỉ nội bộ để upload
MINIO_PUBLIC_ENDPOINT=https://files.example.com  # địa chỉ trình duyệt truy cập; URL tải được ký cho host này
MINIO_ROOT_USER=...
MINIO_ROOT_PASSWORD=...
```

Thiếu các biến này thì `generate-pdf` trả HTTP 503 "Kho lưu trữ hóa đơn chưa được cấu hình".

> **Lưu ý pháp lý:** chứng từ do hệ thống sinh ra là **bảng kê nội bộ, chưa gắn chữ ký số** của tổ chức cung cấp dịch vụ chứng thực (CA) và chưa được gửi cơ quan thuế. Cấu trúc XML bám theo QĐ 1450/QĐ-TCT nhưng cần bộ phận kế toán/pháp chế đối chiếu trước khi dùng làm hóa đơn điện tử chính thức.

### 4.6. Kiểm thử & kiểm định CI cục bộ

Workflow [`.github/workflows/ci.yml`](.github/workflows/ci.yml) gồm 3 job: `Secret Scan (Gitleaks)`, `Validate Backend & Open Data` và `Docker Build Smoke Check` (build cả `Dockerfile` chính và 3 plugin với Buildx cache `type=gha`, `push: false`).

```bash
bash scripts/check_spdx.sh
python scripts/audit_nv18_csv.py
pytest -v
docker compose config -q
```

---

## 5. Liên kết hệ sinh thái & Giấy phép

### 5.1. Liên kết

| Repository | Liên kết |
| :--- | :--- |
| Core (Lớp 1) | https://github.com/Olympic-OpenSource/itasset-dxos-core |
| Backend (Lớp 3) | https://github.com/Olympic-OpenSource/itasset-dxos-backend |
| Frontend (Lớp 2) | https://github.com/Olympic-OpenSource/itasset-dxos-frontend |
| Tài liệu | https://github.com/Olympic-OpenSource/itasset-document · https://olympic-opensource.github.io/itasset-document/ |

### 5.2. Giấy phép

Toàn bộ mã nguồn và kịch bản trong `itasset-dxos-backend` được phát hành theo giấy phép [Apache License 2.0](LICENSE) (`SPDX-License-Identifier: Apache-2.0`). Nguồn gốc và giấy phép của bộ dữ liệu mở trong `/data/` (Microsoft Azure Public Dataset v1 — CC-BY 4.0, Vantage Cloud Pricing — MIT, Azure Retail Prices API) được ghi rõ tại [`data/DATA_LICENSES.md`](data/DATA_LICENSES.md).

### Định hướng phát triển (Roadmap)

Các hạng mục sau **chưa được hiện thực trên nhánh `main`**:

- Endpoint `GET /api/v1/me` độc lập (hiện Frontend suy xuất phiên đăng nhập trực tiếp từ JWT Keycloak và `GET /api/v1/dashboard/summary`).
- Cơ chế quy đổi tỷ giá đa tiền tệ tự động (hiện giữ nguyên đơn vị tiền tệ gốc của từng tài sản để tránh sai số kế toán).
- Thu hồi tài nguyên đám mây tự động hoàn toàn không qua bước xác nhận (hiện giữ nguyên tắc *Human-in-the-Loop*).
