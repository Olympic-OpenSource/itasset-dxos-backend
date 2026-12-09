<!-- SPDX-License-Identifier: Apache-2.0 -->
# Giấy phép Phần mềm & Thành phần Bên thứ ba — kho `itasset-dxos-backend` (`THIRD_PARTY_LICENSES.md`)

Tài liệu liệt kê thư viện Python, container image, mô hình AI và dịch vụ bên ngoài mà kho **itasset-dxos-backend** sử dụng. Bản tổng hợp cho cả hệ sinh thái (3 kho) nằm tại `THIRD_PARTY_LICENSES.md` của kho `itasset-dxos-core`.

- Phiên bản gói lấy từ `requirements.txt`, `plugins/*/requirements.txt`, `scripts/requirements.txt` (đã ghim `==`).
- Giấy phép lấy từ **metadata của chính gói đã cài** (cài thực tế trong container `python:3.12-slim`), đối chiếu thêm tệp LICENSE chính thức ở các trường hợp metadata mơ hồ. Ngày kiểm tra: **2026-12-06**.
- Kho **không chứa mã nguồn hay tệp nhị phân của bên thứ ba**: mọi thư viện Python được cài qua `pip` khi build image và phông Unicode `fonts-dejavu-core` được cài từ kho Debian hệ thống trong `Dockerfile`, không sao chép vào Git (tuân thủ PoF-05). Cập nhật: **2026-12-08**.

## 1. Container image

| Image | Dùng ở | Giấy phép | Ghi chú |
|---|---|---|---|
| `python:3.12-slim` | Dockerfile Backend và 3 Plugin | Python: PSF-2.0; thành phần Debian: theo từng gói | Base image, không chỉnh sửa |
| `ollama/ollama:0.5.13` | `docker-compose.yml` (profile `plugin-finops`) | MIT (đã đối chiếu LICENSE của kho `ollama/ollama`) | Chạy độc lập, giao tiếp qua HTTP |
| `qdrant/qdrant:v1.13.4` | `docker-compose.yml` (profile `plugin-finops`) | Apache-2.0 (đã đối chiếu LICENSE của kho `qdrant/qdrant`) | Chạy độc lập, giao tiếp qua HTTP/gRPC |
| `tecnativa/docker-socket-proxy:0.3.0` | `docker-compose.yml` (profile `plugin-infra`) | Apache-2.0 | Proxy phân quyền tối thiểu cho Docker API (`EXEC=0`, `VOLUMES=0`, `SWARM=0`), cách ly `plugin-infra-provisioner` khỏi raw `/var/run/docker.sock` |

## 2. Thư viện Python — phụ thuộc trực tiếp (khai báo trong `requirements*.txt`)

| Gói | Phiên bản | Giấy phép | Nguồn chính thức | Mục đích (thành phần dùng) |
|---|---|---|---|---|
| `docker` | `7.1.0` | Apache-2.0 | https://github.com/docker/docker-py | Docker SDK cấp/thu hồi container sandbox (infra-provisioner) |
| `Faker` | `33.1.0` | MIT License | https://github.com/joke2k/faker | Sinh nhân sự giả lập (seed=2026) (scripts/seed_data.py) |
| `fastapi` | `0.115.6` | MIT License | https://github.com/fastapi/fastapi | Khung REST API (Backend Core, iam-lifecycle, infra-provisioner, finops-ai) |
| `fastembed` | `0.6.0` | Apache-2.0 (đã đối chiếu tệp LICENSE của kho `qdrant/fastembed`; metadata gói 0.6.0 trên PyPI ghi nhầm "Other/Proprietary") | https://github.com/qdrant/fastembed | Sinh embedding cục bộ cho RAG quy chế (finops-ai, scripts/ingest_policies.py) |
| `httpx` | `0.28.1` | BSD License | https://github.com/encode/httpx | HTTP client (Keycloak Admin API, n8n, Ollama, Groq tùy chọn) (Backend Core và 3 Plugin) |
| `minio` | `7.2.15` | Apache Software License | https://github.com/minio/minio-py | Client S3 API: nạp quy chế vào MinIO (scripts/ingest_policies.py); lưu PDF hóa đơn vào bucket `invoices` và ký presigned URL 2 giờ (plugins/invoice_compliance) |
| `psycopg` | `3.2.3` | LGPL-3.0-or-later (GNU LGPLv3) | https://psycopg.org/psycopg3/ | Driver PostgreSQL (kèm `psycopg-binary`) (Backend Core, finops-ai) |
| `pydantic` | `2.10.3` | MIT License | https://github.com/pydantic/pydantic | Kiểm định schema Request/Response và Poka-yoke (Backend Core và 3 Plugin) |
| `PyJWT` | `2.10.1` | MIT License | https://github.com/jpadilla/pyjwt | Xác minh JWT RS256 (JWKS Keycloak) và ký JWT HS256 cho Metabase Signed Embedding (Backend Core) |
| `cryptography` | `44.0.1` | Apache-2.0 OR BSD-3-Clause | https://github.com/pyca/cryptography | Backend mật mã cho PyJWT xác minh chữ ký RS256 qua JWKS Keycloak (`app/auth.py`) |
| `reportlab` | `4.5.1` | BSD License (metadata: "BSD license (see license.txt for details), Copyright (c) 2000-2025, ReportLab Inc.") | https://www.reportlab.com/ | Dựng PDF bảng kê hóa đơn FinOps (plugins/invoice_compliance) |
| `qdrant-client` | `1.13.3` | Apache Software License | https://github.com/qdrant/qdrant-client | Client Vector DB Qdrant (finops-ai, scripts/ingest_policies.py) |
| `uvicorn` | `0.32.1` | BSD License | https://www.uvicorn.org/ | ASGI server (Backend Core và 3 Plugin) |

**Yêu cầu ghi công / thông báo:**
- Các gói MIT, BSD, Apache-2.0 yêu cầu giữ nguyên thông báo bản quyền khi phân phối lại; dự án **không phân phối lại mã nguồn của chúng**, chỉ cài qua `pip`.
- `psycopg` theo **LGPL-3.0**: dự án chỉ **liên kết động** (import) bản nguyên gốc từ PyPI, không sửa đổi; người dùng có thể thay thế bằng phiên bản khác của thư viện.

### Phông chữ hệ thống (cài qua `Dockerfile`, không commit vào Git)

| Thành phần | Phiên bản | Giấy phép | Nguồn | Cách cài đặt / mục đích |
|---|---|---|---|---|
| DejaVu Sans, DejaVu Sans Bold (`fonts-dejavu-core`) | 2.37 (Debian package) | Bitstream Vera Fonts License; phần mở rộng DejaVu thuộc public domain | https://dejavu-fonts.github.io/ | Cài qua `apt-get install fonts-dejavu-core` trong `Dockerfile` để nhúng vào PDF tiếng Việt (hoặc dùng phông Unicode hệ thống / `INVOICE_PDF_FONT_PATH`) |

Kho không còn lưu tệp nhị phân `.ttf` của bên thứ ba trong Git, đáp ứng chặt chẽ tiêu chí chống bundling (PoF-05).

## 3. Thư viện Python — phụ thuộc gián tiếp (kéo theo khi cài)

Danh sách đầy đủ các gói được cài cùng 4 tệp `requirements` (bỏ công cụ kiểm thử `pytest`, `pluggy`, `iniconfig`, `pygments` và `pip`). Giấy phép ghi đúng như metadata của gói.

| Gói | Phiên bản | Giấy phép |
|---|---|---|
| `annotated-types` | `0.8.0` | MIT |
| `anyio` | `4.16.0` | MIT |
| `argon2-cffi` | `25.1.0` | MIT |
| `argon2-cffi-bindings` | `26.2.0` | MIT |
| `certifi` | `2026.11.20` | Mozilla Public License 2.0 (MPL 2.0) |
| `cffi` | `2.1.1` | MIT-0 |
| `charset-normalizer` | `3.5.3` | MIT |
| `click` | `8.5.1` | BSD-3-Clause |
| `filelock` | `4.3.3` | MIT |
| `flatbuffers` | `25.12.19` | Apache Software License |
| `fsspec` | `2026.9.0` | BSD-3-Clause |
| `grpcio` | `1.86.0` | Apache-2.0 |
| `grpcio-tools` | `1.86.0` | Apache-2.0 |
| `h11` | `0.16.0` | MIT License |
| `h2` | `4.4.1` | MIT |
| `hf-xet` | `1.8.0` | Apache-2.0 |
| `hpack` | `4.2.0` | MIT |
| `httpcore` | `1.0.9` | BSD-3-Clause |
| `httptools` | `0.9.0` | MIT |
| `huggingface_hub` | `0.36.2` | Apache Software License |
| `hyperframe` | `6.1.0` | MIT License |
| `idna` | `3.21` | BSD-3-Clause |
| `loguru` | `0.7.3` | MIT License |
| `mmh3` | `5.3.2` | MIT License |
| `numpy` | `2.5.5` | BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0 |
| `onnxruntime` | `1.32.0` | MIT License |
| `packaging` | `26.4` | Apache-2.0 OR BSD-2-Clause |
| `pillow` | `11.3.0` | MIT-CMU |
| `portalocker` | `2.10.1` | BSD License |
| `protobuf` | `7.36.2` | 3-Clause BSD License |
| `py_rust_stemmers` | `0.1.8` | MIT (theo kho `qdrant/py-rust-stemmers` trên GitHub; metadata PyPI không khai báo giấy phép — cần nhóm xác nhận) |
| `pycparser` | `3.12` | BSD-3-Clause |
| `pycryptodome` | `4.7.0` | BSD-2-Clause AND Unlicense AND MIT |
| `pydantic_core` | `2.27.1` | MIT License |
| `python-dateutil` | `4.0.0` | BSD-3-Clause |
| `python-dotenv` | `1.2.4` | BSD-3-Clause |
| `PyYAML` | `6.0.4` | MIT License |
| `requests` | `2.34.2` | Apache Software License |
| `starlette` | `0.41.3` | BSD License |
| `tokenizers` | `0.23.3` | Apache Software License |
| `tqdm` | `4.70.1` | MPL-2.0 AND MIT |
| `typing_extensions` | `4.16.0` | PSF-2.0 |
| `tzdata` | `2026.6` | Apache-2.0 |
| `urllib3` | `2.8.0` | MIT |
| `uvloop` | `0.23.0` | Apache Software License; MIT License |
| `watchfiles` | `1.3.0` | MIT License |
| `websockets` | `17.4` | BSD-3-Clause |

**Lưu ý giấy phép đáng chú ý:**
- `certifi` và `tqdm` (một phần) theo **MPL-2.0** (copyleft mức tệp): chỉ dùng nguyên bản qua `pip`, không sửa đổi.
- `numpy` có giấy phép tổng hợp (BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0), `pycryptodome` (BSD-2-Clause AND Unlicense AND MIT), `uvloop` (Apache-2.0 hoặc MIT) — đều là giấy phép cho phép.
- Một số gói chỉ ghi giấy phép dạng "BSD License" / "Apache Software License" ở phần phân loại (không nêu biến thể cụ thể).
- `py_rust_stemmers` (kéo theo `fastembed`): metadata PyPI **không khai báo giấy phép**; kho GitHub `qdrant/py-rust-stemmers` hiển thị MIT. **Cần nhóm xác nhận** trước khi nộp.

## 4. Mô hình AI và dịch vụ bên ngoài

| Thành phần | Giấy phép | Cách dùng | Ghi chú |
|---|---|---|---|
| Mô hình `qwen2.5:1.5b` (Qwen2.5-1.5B-Instruct) | Apache-2.0 (đã đối chiếu thẻ mô hình trên Hugging Face) | Chạy cục bộ qua Ollama; tùy chọn `CHATBOT_USE_OLLAMA=true` | Chỉ biến thể 1.5B được dự án dùng |
| Mô hình embedding `BAAI/bge-small-en-v1.5` | MIT (đã đối chiếu thẻ mô hình trên Hugging Face) | `fastembed` **tải về lúc chạy lần đầu** từ Hugging Face | Cần Internet lần đầu hoặc nạp sẵn cache để chạy offline |
| Groq API, mô hình `openai/gpt-oss-120b` | Trọng số mô hình: Apache-2.0 (đã đối chiếu Hugging Face). **Điều khoản sử dụng dịch vụ Groq: chưa xác minh** | **Tùy chọn**, chỉ bật khi đặt `GROQ_API_KEY`; mặc định tắt | Dịch vụ thương mại bên ngoài, không phải thành phần mã nguồn mở; dữ liệu đã lọc theo quyền được gửi ra ngoài khi bật |

## 5. Dữ liệu mở

Nguồn gốc và giấy phép các bộ dữ liệu: xem `data/DATA_LICENSES.md`.

## 6. Mục cần nhóm xác nhận

1. `py_rust_stemmers`: xác nhận MIT (mục 3).
2. Điều khoản dịch vụ Groq nếu nhóm quyết định bật tùy chọn này khi trình diễn.
3. Chuỗi cung ứng mô hình embedding: chạy offline cần nạp sẵn cache `fastembed`.
