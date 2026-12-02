<!-- SPDX-License-Identifier: Apache-2.0 -->
# Processed Open Datasets (`/data/processed/`)

Thư mục chứa 3 tệp CSV sạch, chuẩn UTF-8 (Unix LF, không BOM), không chứa giá trị `NaN`/rỗng, khớp trực tiếp schema trong `postgres/01_schema.sql` cho `seed_data.py`.

## 1. `server_traces_sample.csv`
- **Nguồn:** Lọc từ Azure Public Dataset v1 (`vmtable.csv.gz`, **CC-BY 4.0**).
- **Quy mô:** **100 máy ảo thật** hoạt động liên tục **18–30 ngày** (tổng **5.892 dòng** = 2.946 dòng CPU + 2.946 dòng RAM), gồm **20 máy nhàn rỗi (`CPU < 5%`)**, 50 máy tải trung bình (`5%–45%`) và 30 máy tải cao (`>= 45%`).
- **Cột dữ liệu (khớp `telemetry_metrics` + khóa nối `cloud_pricing`):**
  - `asset_tag`: Mã tài sản chuẩn (`az-vm-001` .. `az-vm-100`).
  - `recorded_at`: Mốc thời gian chuẩn **RFC3339 / ISO 8601** (`2026-11-02T00:00:00Z` .. `2026-12-01T00:00:00Z`).
  - `metric_name`: `cpu_utilization_percent` hoặc `memory_utilization_percent`.
  - `metric_value`: Giá trị tải (`0.0` – `100.0`).
  - `unit`: `percent`.
  - `instance_type`, `provider`, `region`, `vcpu`, `memory_gb`: Khớp **100/100 máy** với `cloud_pricing.csv`.
  - `vm_category`, `is_idle_candidate`: Phân loại workload và cờ nhận diện máy nhàn rỗi (`true` khi `CPU < 5%`).

## 2. `cloud_pricing.csv`
- **Nguồn:** Vantage Cloud Pricing (`instances.vantage.sh/instances.json`, **MIT**) + Azure Retail Prices API công khai (`prices.azure.com/api/retail/prices`).
- **Quy mô:** **2.797 dòng** (**2.756** dòng `provider=aws` tại `ap-southeast-1`, `us-east-1`, `eu-west-1` + **41** dòng `provider=azure` tại `eastus`, `southeastasia`).
- **Cột dữ liệu:** `provider`, `region`, `instance_type`, `vcpu`, `memory_gb`, `hourly_price`, `monthly_price` (`hourly_price * 730`), `currency`, `family`, `arch`, `physical_processor`.

## 3. `saas_catalog.csv`
- **Nguồn:** Bảng giá niêm yết công khai của 10 nhà cung cấp SaaS phổ biến.
- **Quy mô:** **10 dòng**.
- **Cột dữ liệu:** `app_name`, `license_type`, `monthly_cost_per_user`, `currency`, `vendor`, `category`, `pricing_url`.
