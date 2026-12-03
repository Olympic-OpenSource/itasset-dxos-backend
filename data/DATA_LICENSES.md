<!-- SPDX-License-Identifier: Apache-2.0 -->
# Hồ sơ Nguồn gốc & Giấy phép Dữ liệu Mở (`DATA_LICENSES.md`)

Tài liệu khai báo minh bạch nguồn gốc, tổ chức phát hành, đường dẫn gốc, giấy phép sử dụng và mục đích áp dụng cho toàn bộ bộ dữ liệu mở (`/data/raw/`, `/data/processed/`) và kho tri thức quy chế RAG (`/data/policies/`) của dự án **ITAsset & FinOps DX-OS (OLP PMNM 2026)**.

## 1. Bảng kê Nguồn gốc Dữ liệu Mở & Tài liệu Tham chiếu (Open Data Provenance)

| Tên bộ dữ liệu / Nguồn | Tổ chức phát hành | Đường dẫn gốc (URL) | Giấy phép sử dụng | Mục đích dùng trong dự án & Tệp áp dụng |
|---|---|---|---|---|
| **Azure Public Dataset v1** (`vmtable.csv.gz`) | Microsoft Research | https://github.com/Azure/AzurePublicDataset/releases/download/dataset-v1/trace_data_vmtable_vmtable.csv.gz | **CC-BY 4.0** | Lọc 100 VM thật chạy liên tục 18–30 ngày (gồm 20 VM nhàn rỗi `CPU < 5%`) tạo chuỗi telemetry `cpu_utilization_percent` và `memory_utilization_percent` tại `data/processed/server_traces_sample.csv` & lát cắt gốc `data/raw/azure_vmtable_raw_sample.csv`. |
| **Vantage Cloud Pricing** (`ec2instances.info`) | Vantage (`vantage-sh`) | https://instances.vantage.sh/instances.json | **MIT** | Bảng giá 2.756 cấu hình AWS Linux On-Demand tại 3 vùng (`ap-southeast-1`, `us-east-1`, `eu-west-1`, `vcpu <= 64`) trong `data/processed/cloud_pricing.csv` & lát cắt gốc `data/raw/vantage_instances_raw_sample.json`. |
| **Azure Retail Prices API** | Microsoft Azure | https://prices.azure.com/api/retail/prices | **Public Pricing API** (Công khai) | Bổ sung 41 dòng đơn giá Linux Pay-As-You-Go (`38` tại `eastus`, `3` tại `southeastasia`) trong `data/processed/cloud_pricing.csv`, khớp 100% 7 SKU của 100 VM trace. |
| **Bảng giá niêm yết công khai 10 nhà cung cấp SaaS** | GitLab, Figma, Atlassian, Salesforce, Notion, Microsoft, JetBrains, Datadog, Linear, Zoom | Xem từng URL trực tiếp tại cột `pricing_url` trong `data/processed/saas_catalog.csv` | **Dữ liệu giá niêm yết công khai** | Tham chiếu đơn giá SaaS theo user/tháng (`monthly_cost_per_user`) để phát hiện và thu hồi bản quyền bỏ không `> 30 ngày` (`data/processed/saas_catalog.csv`). |
| **NIST SP 800-53 Rev. 5** (Control AC-2) | National Institute of Standards and Technology (NIST) | https://csrc.nist.gov/publications/sp800-53 | **Public Domain** (U.S. Government Work) | Cơ sở quy chế vòng đời tài khoản, khóa phiên tức thì và ghi sổ cái bất biến tại `data/policies/nist_sp800_53_ac2.md` & `data/policies/iso27001_a926_access_revocation.md`. |
| **FinOps Framework** (FinOps Foundation Framework) | FinOps Foundation | https://www.finops.org/framework/ | **CC-BY 4.0** | Chuẩn hóa quy tắc ngân sách theo phòng ban, phát hiện Zombie VM (`< 5% CPU / 14 ngày`), rightsize và thu hồi SaaS `> 30 ngày` trong `data/policies/finops_budget_policy.md`, `finops_idle_resources_policy.md`, `saas_license_governance.md` & `shadow_it_guidelines.md`. |
| **ISO/IEC 27001** (Tham chiếu mã điều khoản `A.9.2.6` / 2022 `A 5.18`) | ISO / IEC | https://www.iso.org/standard/27001 | **Tham chiếu mã tiêu chuẩn** *(không sao chép nguyên văn ISO)* | Tóm lược quy trình nghiệp vụ thu hồi quyền truy cập khi chấm dứt hợp đồng và xử lý tài sản `ORPHANED` trong `data/policies/iso27001_a926_access_revocation.md` & `shadow_it_guidelines.md`. |

> **Ghi chú về công cụ dữ liệu giả lập / lịch làm việc (theo kế hoạch seed NV-10):** `Faker` (MIT — https://github.com/joke2k/faker) và `Nager.Date` (MIT — https://date.nager.at/) chỉ dự kiến sử dụng ở tầng script sinh nhân sự/lịch mẫu (`seed_data.py`), không lưu dữ liệu trực tiếp trong các tệp CSV tĩnh của `/data/`.

## 2. Danh mục Tệp trong Kho Tri thức RAG (`/data/policies/`)
1. `data/policies/iso27001_a926_access_revocation.md` — Quy chế thu hồi quyền truy cập khi chấm dứt hợp đồng theo ISO/IEC 27001 A.9.2.6 & quy trình Kill-switch.
2. `data/policies/finops_budget_policy.md` — Quy chế quản trị ngân sách theo phòng ban (`budget_limit`), ngưỡng `CPU < 5% / 14 ngày` và SaaS `> 30 ngày`.
3. `data/policies/shadow_it_guidelines.md` — Hướng dẫn nhận diện & xử lý Shadow IT / tài sản `ORPHANED` theo luồng H-P-D-I.
4. `data/policies/nist_sp800_53_ac2.md` — Quy chế quản trị tài khoản & kiểm toán theo NIST SP 800-53 AC-2.
5. `data/policies/finops_idle_resources_policy.md` — Quy tắc tối ưu tài nguyên nhàn rỗi theo FinOps Foundation Framework.
6. `data/policies/saas_license_governance.md` — Quy tắc quản trị & thu hồi bản quyền SaaS không hoạt động (`30 ngày`).

## 3. Quy tắc Ánh xạ Cấu hình & Giá (Chống mồ côi Bẫy 2)
Mỗi máy ảo trong `data/processed/server_traces_sample.csv` được gán `provider=azure`, `region=eastus` và `instance_type` khớp chính xác cặp `(vcpu, memory_gb)` từ dữ liệu gốc Azure Public Dataset v1:

| `(vcpu, memory_gb)` gốc | `instance_type` (`cloud_pricing.csv`) | `hourly_price` (USD, `eastus`) | `monthly_price` (USD = `hourly * 730`) |
|---|---|---|---|
| `(1, 0.75)` | `Standard_A0` | `0.0200` | `14.60` |
| `(1, 1.75)` | `Standard_A1` | `0.0600` | `43.80` |
| `(2, 3.50)` | `Standard_A2` | `0.1200` | `87.60` |
| `(4, 7.00)` | `Standard_A3` | `0.2400` | `175.20` |
| `(8, 14.00)` | `Standard_A4` | `0.4800` | `350.40` |
| `(4, 28.00)` | `Standard_D12_v2` | `0.3710` | `270.83` |
| `(8, 56.00)` | `Standard_D13_v2` | `0.7410` | `540.93` |

## 4. Trích dẫn học thuật, Ghi công CC-BY 4.0 & Ranh giới bản quyền
- **Microsoft Azure Public Dataset v1 (CC-BY 4.0 — https://creativecommons.org/licenses/by/4.0/):**
  > Eli Cortez, Anand Bonde, Alexandre Muzio, Mark Russinovich, Marcus Fontoura, and Ricardo Bianchini. *"Resource Central: Understanding and Predicting Workloads for Improved Resource Management in Large Cloud Platforms"*, Proceedings of the 26th Symposium on Operating Systems Principles (SOSP '17), October 2017.
  - *Phần đã chỉnh sửa:* Lọc mẫu 100 máy ảo, chuẩn hóa định danh thành `az-vm-001`..`az-vm-100`, chuyển timestamp sang RFC3339 và gán `instance_type` khớp bảng giá Azure.
- **FinOps Framework (CC-BY 4.0 — https://creativecommons.org/licenses/by/4.0/):**
  - Ghi công: *"FinOps Framework by FinOps Foundation, licensed under CC-BY 4.0."*
  - *Phần đã chỉnh sửa:* Tóm lược quy tắc ngân sách phòng ban, tối ưu tài nguyên nhàn rỗi và quản trị SaaS thành quy chế vận hành nội bộ cho kho RAG (`data/policies/*.md`, phát hành theo **Apache-2.0**).
- **Ranh giới bản quyền ISO/IEC 27001:** Các tài liệu trong `data/policies/` chỉ tóm lược nguyên tắc nghiệp vụ nội bộ và ánh xạ mã điều khoản `ISO/IEC 27001 A.9.2.6` để đối soát, **không sao chép nguyên văn nội dung tiêu chuẩn ISO có bản quyền**.

## 5. Cam kết 0 PII (Zero Personally Identifiable Information)
- Toàn bộ định danh máy ảo từ Azure Public Dataset đã được ẩn danh sẵn bằng hàm băm từ nguồn phát hành; dự án chuẩn hóa thành mã kỹ thuật `az-vm-001` .. `az-vm-100`.
- Không chứa họ tên thật, email cá nhân, số điện thoại, địa chỉ IP nội bộ, khóa bí mật hay bất kỳ dữ liệu định danh cá nhân (PII) nào trong `/data/`.
