<!-- SPDX-License-Identifier: Apache-2.0 -->
# Raw Open Data Provenance (`/data/raw/`)

Thư mục này lưu lát cắt dữ liệu thô (raw sample `< 500 KB`) và ghi nhận nguồn gốc minh bạch cho bộ dữ liệu mở của dự án **ITAsset & FinOps DX-OS (OLP 2026)**. Chi tiết giấy phép và bảng ánh xạ chuẩn hóa xem tại [../DATA_LICENSES.md](../DATA_LICENSES.md).

## Danh mục nguồn dữ liệu mở

| Tệp trong `/data/raw/` | Nguồn gốc | URL tải gốc | Giấy phép | Mô tả |
|---|---|---|---|---|
| `azure_vmtable_raw_sample.csv` | Microsoft Azure Public Dataset v1 | https://github.com/Azure/AzurePublicDataset/releases/download/dataset-v1/trace_data_vmtable_vmtable.csv.gz | **CC-BY 4.0** | 100 dòng VM thật (chạy 18–30 ngày) trích từ `vmtable.csv.gz` (~2,01 triệu VM). |
| `vantage_instances_raw_sample.json` | Vantage Cloud Pricing (`vantage-sh/ec2instances.info`) | https://instances.vantage.sh/instances.json | **MIT** | 15 mẫu cấu hình & đơn giá VM công khai trích từ `instances.json`. |
| *(Tham chiếu Azure SKU & SaaS)* | Azure Retail Prices API & Trang giá hãng SaaS | https://prices.azure.com/api/retail/prices | Công khai | Đơn giá Linux Pay-As-You-Go cho 7 SKU Azure (`Standard_A0`..`A4`, `Standard_D12_v2`, `Standard_D13_v2`) và 10 SaaS. |
