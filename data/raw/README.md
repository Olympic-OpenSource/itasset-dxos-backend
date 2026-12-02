<!-- SPDX-License-Identifier: Apache-2.0 -->
# Raw Open Data Provenance (`/data/raw/`)

Thư mục này lưu lát cắt dữ liệu thô (raw sample `< 500 KB`) và ghi nhận nguồn gốc minh bạch cho bộ dữ liệu mở của dự án **ITAsset & FinOps DX-OS (OLP 2026)**. Các kho lưu trữ gốc có dung lượng hàng trăm MB đến hàng trăm GB nên không commit toàn bộ tệp nén lên Git.

## Danh mục nguồn dữ liệu mở

| Tệp trong `/data/raw/` | Nguồn gốc | URL tải gốc | Giấy phép | Mô tả |
|---|---|---|---|---|
| `azure_vmtable_raw_sample.csv` | Microsoft Azure Public Dataset v1 | https://github.com/Azure/AzurePublicDataset/releases/download/dataset-v1/trace_data_vmtable_vmtable.csv.gz | **CC-BY 4.0** | 100 dòng VM thật (chạy 14–30 ngày) trích từ `vmtable.csv.gz` (~2,01 triệu VM) theo schema tại `schema.csv`. |
| `vantage_instances_raw_sample.json` | Vantage Cloud Pricing (`vantage-sh/ec2instances.info`) | https://instances.vantage.sh/instances.json | **MIT** | 15 mẫu cấu hình & đơn giá VM công khai vùng `ap-southeast-1`, `us-east-1` trích từ `instances.json`. |
| *(Tham chiếu cho `saas_catalog.csv`)* | Bảng giá công khai các hãng SaaS | Xem cột `pricing_url` trong `/data/processed/saas_catalog.csv` | Dữ liệu giá niêm yết công khai | 10 phần mềm SaaS phổ biến (GitLab, Figma, Jira Software, Slack, Notion, GitHub, JetBrains, Datadog, Linear, Zoom). |

## Trích dẫn học thuật (theo yêu cầu CC-BY 4.0 của AzurePublicDataset)
> Eli Cortez, Anand Bonde, Alexandre Muzio, Mark Russinovich, Marcus Fontoura, and Ricardo Bianchini. *"Resource Central: Understanding and Predicting Workloads for Improved Resource Management in Large Cloud Platforms"*, SOSP '17.
