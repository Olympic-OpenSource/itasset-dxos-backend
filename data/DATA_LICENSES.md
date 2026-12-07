<!-- SPDX-License-Identifier: Apache-2.0 -->
# Hồ sơ Nguồn gốc & Giấy phép Dữ liệu Mở (`DATA_LICENSES.md`)

Tài liệu khai báo minh bạch nguồn gốc, tổ chức phát hành, đường dẫn gốc, giấy phép sử dụng và mục đích áp dụng cho toàn bộ bộ dữ liệu mở (`/data/raw/`, `/data/processed/`) và kho tri thức quy chế RAG (`/data/policies/`) của dự án **ITAsset & FinOps DX-OS (OLP PMNM 2026)**.

## 1. Bảng kê Nguồn gốc Dữ liệu Mở & Tài liệu Tham chiếu (Open Data Provenance)

Ngày rà soát: **2026-12-06**. Cột *Trạng thái xác minh* ghi rõ điều gì **đã được đối chiếu với nguồn chính thức** và điều gì **chưa**. Mục nào chưa xác minh được **không** được coi là đã có giấy phép mở.

| Nguồn | Nguồn gốc / URL chính thức | Dữ liệu được dùng & mục đích (tệp áp dụng) | Giấy phép / điều khoản | Yêu cầu ghi công | Giới hạn sử dụng / phân phối | Trạng thái xác minh |
|---|---|---|---|---|---|---|
| **Azure Public Dataset v1** (`vmtable.csv.gz`) — Microsoft Research | https://github.com/Azure/AzurePublicDataset (tệp: https://github.com/Azure/AzurePublicDataset/releases/download/dataset-v1/trace_data_vmtable_vmtable.csv.gz) | Lọc 100 VM chạy liên tục 18–30 ngày (20 VM nhàn rỗi `CPU < 5%`) → chuỗi telemetry `data/processed/server_traces_sample.csv`; lát cắt gốc `data/raw/azure_vmtable_raw_sample.csv` | **CC-BY 4.0** | **Bắt buộc** — trích dẫn bài báo SOSP '17 và nêu rõ phần đã chỉnh sửa (mục 4) | Được chia sẻ/chỉnh sửa nếu ghi công và nêu thay đổi | ✅ Đã đối chiếu: tệp `LICENSE` của kho `Azure/AzurePublicDataset` là "Attribution 4.0 International". Chưa đối chiếu riêng từng tệp tải về |
| **Vantage Cloud Pricing** (`instances.json`, từ kho `ec2instances.info`) — Vantage | https://instances.vantage.sh/instances.json — kho: https://github.com/vantage-sh/ec2instances.info | Bảng giá 2.756 cấu hình AWS Linux On-Demand tại 3 vùng → `data/processed/cloud_pricing.csv`; lát cắt gốc `data/raw/vantage_instances_raw_sample.json` | **MIT** (giấy phép của kho nguồn) | Giữ thông báo bản quyền MIT khi phân phối lại | Theo MIT; điều khoản của dữ liệu giá AWS gốc **không được nêu trong kho** | ⚠ Đã đối chiếu `LICENSE` (MIT, © Garret Heaton) của kho. **Chưa xác minh** điều khoản của dữ liệu giá AWS mà kho này tổng hợp |
| **Azure Retail Prices API** — Microsoft | https://prices.azure.com/api/retail/prices | 41 dòng đơn giá Linux Pay-As-You-Go (`38` tại `eastus`, `3` tại `southeastasia`) trong `data/processed/cloud_pricing.csv` | **Chưa xác minh** — đây là API công khai, **không phải** giấy phép mở; áp dụng điều khoản của Microsoft | Chưa xác định | Chưa xác định (quyền lưu trữ/phân phối lại dữ liệu giá chưa được xác nhận) | ❌ **License chưa xác minh** — nhóm cần đọc điều khoản API/Microsoft và quyết định giữ hay thay bằng dữ liệu có giấy phép mở |
| **Bảng giá niêm yết công khai của 10 nhà cung cấp SaaS** (GitLab, Figma, Atlassian, Salesforce, Notion, Microsoft, JetBrains, Datadog, Linear, Zoom) | URL từng nhà cung cấp tại cột `pricing_url` trong `data/processed/saas_catalog.csv` | Đơn giá `monthly_cost_per_user` để phát hiện bản quyền bỏ không `> 30 ngày` (`data/processed/saas_catalog.csv`) | **Chưa xác minh** — dữ kiện giá niêm yết, không có giấy phép mở được xác nhận | Chưa xác định | Chưa xác định | ❌ **License chưa xác minh** — nên ghi rõ nguồn/ngày thu thập và để nhóm đánh giá rủi ro |
| **NIST SP 800-53 Rev. 5** (Control AC-2) — NIST | https://csrc.nist.gov/publications/sp800-53 | Cơ sở viết quy chế vòng đời tài khoản: `data/policies/nist_sp800_53_ac2.md`, `data/policies/iso27001_a926_access_revocation.md` (tóm lược bằng lời của nhóm) | Công bố là **Public Domain** (tác phẩm của Chính phủ Hoa Kỳ) — theo tuyên bố trước đây của nhóm | Không bắt buộc (nên ghi nguồn) | Không áp dụng cho nội dung tóm lược | ⚠ **Chưa xác minh lại**: trang điều khoản bản quyền của NIST không truy cập được khi rà soát (2026-12-06) |
| **FinOps Framework** — FinOps Foundation | https://www.finops.org/framework/ | Quy tắc ngân sách, Zombie VM, rightsize, SaaS: `data/policies/finops_budget_policy.md`, `finops_idle_resources_policy.md`, `saas_license_governance.md`, `shadow_it_guidelines.md` (tóm lược bằng lời của nhóm) | **CC-BY 4.0** (theo tuyên bố của nhóm và một nguồn thứ cấp) | **Bắt buộc** — câu ghi công ở mục 4 | Ghi công, nêu thay đổi | ⚠ **Chưa xác minh từ nguồn chính thức**: trang `finops.org/framework/` không hiển thị điều khoản giấy phép khi rà soát |
| **ISO/IEC 27001** (mã điều khoản `A.9.2.6` / bản 2022 `A 5.18`) — ISO/IEC | https://www.iso.org/standard/27001 | Chỉ tham chiếu mã điều khoản; tóm lược nghiệp vụ tại `data/policies/iso27001_a926_access_revocation.md`, `shadow_it_guidelines.md` | Tiêu chuẩn có bản quyền; dự án **không sao chép nguyên văn** | Không áp dụng | Không được sao chép nguyên văn tiêu chuẩn | ⚠ Chưa đối chiếu từng đoạn văn bản chính sách với tiêu chuẩn gốc để xác nhận không trùng nguyên văn |
| **Faker** (thư viện sinh dữ liệu giả) — joke2k | https://github.com/joke2k/faker | `scripts/seed_data.py` sinh 46 nhân sự giả lập (`Faker.seed(2026)`); **không lưu** dữ liệu Faker thành tệp tĩnh trong `/data/` | **MIT** (metadata gói `faker==33.1.0`) | Giữ thông báo MIT nếu phân phối lại | Theo MIT | ✅ Đã đối chiếu metadata gói |

**Ghi chú:** `Nager.Date` từng được nhắc trong kế hoạch nhưng **không được dùng ở bất kỳ tệp mã nào** của kho (đã tìm kiếm) nên không khai báo là nguồn dữ liệu. Mô hình AI và mô hình embedding được liệt kê trong `THIRD_PARTY_LICENSES.md`.

**Tóm tắt trạng thái:** 2 nguồn đã xác minh hoàn toàn (Azure Public Dataset, Faker); 4 nguồn xác minh một phần hoặc còn điểm tồn đọng (Vantage — thiếu điều khoản dữ liệu giá AWS gốc; NIST; FinOps Framework; ISO/IEC 27001); **2 nguồn license chưa xác minh** (Azure Retail Prices API, bảng giá SaaS).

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
