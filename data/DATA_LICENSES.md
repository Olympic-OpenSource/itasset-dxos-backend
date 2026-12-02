<!-- SPDX-License-Identifier: Apache-2.0 -->
# Open Data Provenance & Licensing Registry (`DATA_LICENSES.md`)

Tài liệu này ghi nhận đầy đủ nguồn gốc công khai, giấy phép pháp lý (PoF-05), phần chỉnh sửa dữ liệu và cam kết bảo vệ dữ liệu cá nhân cho toàn bộ bộ dữ liệu mở và kho quy chế RAG trong `itasset-dxos-backend/data/`.

## 1. Danh mục nguồn dữ liệu mở & Giấy phép

| Tài sản dữ liệu / Tài liệu | Nguồn gốc công khai | URL tham chiếu | Giấy phép |
| :--- | :--- | :--- | :--- |
| `data/raw/azure_vmtable_raw_sample.csv` & `data/processed/server_traces_sample.csv` | **Microsoft Azure Public Dataset v1** (`vmtable.csv.gz`) | https://github.com/Azure/AzurePublicDataset | **CC-BY 4.0** |
| `data/processed/cloud_pricing.csv` (Azure `eastus` SKUs) | **Microsoft Azure Retail Prices API** (`prices.azure.com`) | https://prices.azure.com/api/retail/prices | **Public API** (Microsoft Public Retail Pricing Data) |
| `data/processed/cloud_pricing.csv` (10 AWS `ap-southeast-1` baseline rows) | **Vantage Cloud Pricing** (`ec2instances.info`) | https://instances.vantage.sh/instances.json | **MIT License** |
| `data/processed/saas_catalog.csv` | Bảng giá niêm yết công khai của các hãng SaaS (tham chiếu mô phỏng) | Trang pricing chính thức của GitHub, Figma, Atlassian, GitLab, Slack, Notion, JetBrains, Datadog, Linear, Zoom | Dữ liệu giá niêm yết công khai |
| `data/policies/nist_sp800_53_ac2.md` | **NIST SP 800-53 Rev. 5** (Control AC-2) & đối chiếu nguyên tắc ISO/IEC 27001 A.9.2.6 | https://csrc.nist.gov/publications/sp800-53 | **Public Domain** (U.S. Government Work / NIST) |
| `data/policies/finops_idle_resources_policy.md` & `data/policies/saas_license_governance.md` | **FinOps Framework** (FinOps Foundation Framework) | https://www.finops.org/framework/ | **CC-BY 4.0** |

## 2. Ghi công bắt buộc & Mô tả phần chỉnh sửa (Attribution & Modifications)
* **Microsoft Azure Public Dataset v1 (CC-BY 4.0 — https://creativecommons.org/licenses/by/4.0/):**
  > Eli Cortez, Anand Bonde, Alexandre Muzio, Mark Russinovich, Marcus Fontoura, and Ricardo Bianchini. *"Resource Central: Understanding and Predicting Workloads for Improved Resource Management in Large Cloud Platforms"*, Proceedings of the 26th Symposium on Operating Systems Principles (**SOSP '17**), 2017.
  * *Phần đã chỉnh sửa so với bản gốc:* Trích mẫu 100 máy ảo từ `vmtable.csv.gz`, đổi định danh thành `az-vm-001`..`az-vm-100`, chuẩn hóa cột thời gian theo RFC3339, chuyển đổi sang cấu trúc `telemetry_metrics` và ánh xạ cấu hình `(vcpu, memory_gb)` sang SKU Azure thật (`Standard_D13_v2`, `Standard_D12_v2`, v.v.) để liên kết bảng giá.
* **FinOps Framework (CC-BY 4.0 — https://creativecommons.org/licenses/by/4.0/):**
  * Ghi công: *"FinOps Framework by FinOps Foundation, licensed under CC-BY 4.0."*
  * *Phần đã chỉnh sửa:* Tóm lược các nguyên tắc tối ưu tài nguyên nhàn rỗi và quản trị SaaS thành văn bản quy chế vận hành nội bộ dùng cho kho tri thức RAG.
* **Ranh giới bản quyền ISO/IEC 27001:** Các tệp trong `data/policies/*.md` là tài liệu quy chế nội bộ do nhóm dự án tự biên soạn (phát hành theo giấy phép **Apache-2.0**), dựa trên chuẩn mở **NIST SP 800-53 Rev. 5** và **FinOps Framework**, chỉ ánh xạ tên điều khoản `ISO/IEC 27001 A.9.2.6` và **không sao chép nguyên văn nội dung tài liệu tiêu chuẩn ISO có bản quyền**.

## 3. Cam kết 0 PII & An toàn Dữ liệu (Zero PII Pledge)
* **Ẩn danh 100% (0 PII):** Toàn bộ mã máy ảo (`az-vm-001`..`az-vm-100`) được chuẩn hóa từ tập dữ liệu công khai đã băm một chiều của Microsoft Azure; **tuyệt đối không chứa họ tên thật, email cá nhân, số điện thoại, địa chỉ IP nội bộ, khóa bí mật hay dữ liệu doanh nghiệp đóng**. Dữ liệu nhân sự demo khi nạp DB được sinh hoàn toàn bằng thư viện `Faker` (MIT) với seed cố định.
* **Không dữ liệu độc quyền:** Mọi quy chế kiểm soát và mức giá đều lấy từ chuẩn mở quốc tế (NIST Public Domain, FinOps CC-BY 4.0) và REST API công khai không yêu cầu xác thực.