<!-- SPDX-License-Identifier: Apache-2.0 -->
# Giấy phép Thư viện & Thành phần Bên thứ ba (`THIRD_PARTY_LICENSES.md`)

Tài liệu này liệt kê đầy đủ các thư viện Python, base image Docker, dịch vụ container độc lập và bộ dữ liệu mở được sử dụng trong kho mã nguồn **`itasset-dxos-backend`** (Lớp 3 — ITAsset & FinOps DX-OS).

Toàn bộ mã nguồn tự phát triển trong kho lưu trữ này được cấp phép theo **Apache License 2.0** (`SPDX-License-Identifier: Apache-2.0`). Không có thư viện độc quyền hay mã nguồn đóng nào được nhúng hoặc chỉnh sửa trong kho.

## 1. Thư viện Python (`requirements.txt`, `plugins/*/requirements.txt`, `scripts/requirements.txt`)

| Thư viện | Phiên bản | Thành phần sử dụng | Giấy phép |
| :--- | :--- | :--- | :--- |
| `fastapi` | `0.115.6` | Backend Core & 3 Plugin microservices | **MIT** |
| `uvicorn[standard]` | `0.32.1` | ASGI server | **BSD-3-Clause** |
| `pydantic` | `2.10.3` | Kiểm định schema Request/Response & Poka-yoke | **MIT** |
| `psycopg[binary]` | `3.2.3` | Driver PostgreSQL 16 (cài động qua `pip`) | **LGPL-3.0-or-later** |
| `httpx` | `0.28.1` | HTTP client gọi Keycloak Admin API & plugins | **BSD-3-Clause** |
| `reportlab` | `4.5.1` | Plugin `invoice_compliance` kết xuất PDF hóa đơn tiếng Việt | **BSD-3-Clause** |
| `minio` | `7.2.15` | Lưu trữ hóa đơn PDF lên MinIO bucket `invoices` & ký Presigned URL | **Apache-2.0** |
| `docker` | `7.1.0` | `plugin-infra-provisioner` quản lý container sandbox & TTL reaper | **Apache-2.0** |
| `qdrant-client` | `1.13.3` | `plugin-finops-ai` & nạp quy chế RAG vào Qdrant | **Apache-2.0** |
| `fastembed` | `0.6.0` | Nhúng vector văn bản quy chế (`BAAI/bge-small-en-v1.5`) | **Apache-2.0** |
| `faker` | `33.1.0` | `scripts/seed_data.py` sinh danh mục nhân sự mẫu phi PII | **MIT** |

## 2. Base Image & Dịch vụ Container Độc lập (`Dockerfile`, `docker-compose.yml`)

| Thành phần | Image / Gói | Mục đích | Giấy phép |
| :--- | :--- | :--- | :--- |
| **Python Runtime** | `python:3.12-slim` | Base image chạy FastAPI & Plugins | **PSF-2.0** |
| **DejaVu Fonts** | `fonts-dejavu-core` | Font Unicode hỗ trợ đầy đủ dấu tiếng Việt trong PDF | **Bitstream Vera / DejaVu License** |
| **Qdrant** | `qdrant/qdrant:v1.13.4` | Vector DB lưu trữ quy chế RAG (profile `plugin-finops`) | **Apache-2.0** |
| **Ollama** | `ollama/ollama:0.5.13` | Suy luận LLM cục bộ `qwen2.5:1.5b` (profile `plugin-finops`) | **MIT** *(Model `qwen2.5:1.5b`: Apache-2.0)* |

## 3. Bộ dữ liệu Mở & Quy chế Tham chiếu
Chi tiết giấy phép các bộ dữ liệu mở (`Azure Public Dataset v1` — CC-BY 4.0, `Vantage Cloud Pricing` — MIT, `Azure Retail Prices API`, `NIST SP 800-53 AC-2` — Public Domain, `FinOps Framework` — CC-BY 4.0) được ghi đầy đủ tại [`data/DATA_LICENSES.md`](data/DATA_LICENSES.md).

Xem thêm bảng tổng hợp toàn hệ sinh thái tại [`itasset-dxos-core/THIRD_PARTY_LICENSES.md`](https://github.com/Olympic-OpenSource/itasset-dxos-core/blob/main/THIRD_PARTY_LICENSES.md).
