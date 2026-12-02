<!-- SPDX-License-Identifier: Apache-2.0 -->
# Processed Open Datasets (`/data/processed/`)

Thư mục chứa 3 tệp CSV sạch, chuẩn UTF-8 (Unix LF), không chứa giá trị `NaN`/rỗng, sẵn sàng cho `seed_data.py` nạp vào PostgreSQL (`assets`, `telemetry_metrics`, `cloud_pricing`).

## 1. `server_traces_sample.csv`
- **Nguồn:** Lọc từ Azure Public Dataset v1 (`vmtable.csv.gz`, **CC-BY 4.0**).
- **Quy mô:** **100 máy ảo thật** có thời lượng hoạt động liên tục **14–30 ngày** (tổng **2.946 dòng** theo ngày), gồm **20 máy nhàn rỗi (`avg_cpu < 5%`)**, 50 máy tải trung bình (`5%–45%`) và 30 máy tải cao (`>= 45%`).
- **Cột dữ liệu:**
  - `vm_id`: Mã máy chuẩn hóa (`az-vm-001` .. `az-vm-100`).
  - `azure_vm_hash`: 10 ký tự SHA-1 rút gọn từ `vm_id` gốc của Azure để đối chiếu.
  - `vm_category`: Phân loại workload (`Interactive`, `Delay-insensitive`).
  - `vcpu`, `memory_gb`: Cấu hình vCPU & RAM (GB) thật từ Azure Trace.
  - `duration_days`, `day_index`, `recorded_date`: Số ngày chạy (14–30) và chuỗi ngày kết thúc tại `2026-12-01`.
  - `cpu_avg_pct`, `cpu_p95_pct`, `cpu_max_pct`, `mem_avg_pct`: Chỉ số tải CPU/RAM (%) theo ngày.
  - `baseline_avg_cpu_pct`, `is_idle_candidate`: Giá trị trung bình CPU gốc & cờ nhận diện máy nhàn rỗi (`true` khi `< 5%`).

## 2. `cloud_pricing.csv`
- **Nguồn:** Vantage Cloud Pricing (`instances.vantage.sh/instances.json`, **MIT**).
- **Quy mô:** **2.756 dòng** giá AWS Linux On-Demand cho 3 vùng `ap-southeast-1`, `us-east-1`, `eu-west-1` (`vcpu <= 64`).
- **Cột dữ liệu:** `provider`, `region`, `instance_type`, `vcpu`, `memory_gb`, `hourly_price`, `monthly_price` (`hourly_price * 730`), `currency`, `family`, `arch`, `physical_processor` — ánh xạ trực tiếp sang bảng `cloud_pricing` trong `postgres/01_schema.sql`.

## 3. `saas_catalog.csv`
- **Nguồn:** Bảng giá niêm yết công khai của 10 nhà cung cấp SaaS phổ biến.
- **Quy mô:** **10 dòng**.
- **Cột dữ liệu:** `saas_name`, `vendor`, `category`, `plan_tier`, `billing_cycle`, `monthly_price_per_seat_usd`, `currency`, `pricing_url`.
