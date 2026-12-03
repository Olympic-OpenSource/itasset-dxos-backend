<!-- SPDX-License-Identifier: Apache-2.0 -->
# Quy chế Quản trị Ngân sách Cloud & SaaS (FinOps Budget & Optimization Policy)

## 1. Mục tiêu và Phạm vi Áp dụng (Scope & FinOps Framework)
Quy chế này thiết lập chuẩn mực kiểm soát ngân sách theo phòng ban, ngưỡng cấp phát tự phục vụ (*Self-service Guardrails*) và quy tắc thu hồi tài nguyên lãng phí trên nền tảng **ITAsset & FinOps DX-OS**.

Nội dung bám sát **FinOps Foundation Framework** (nhóm năng lực *Usage Optimization* và *Cost Allocation*) nhằm tối ưu 25%–30% chi phí Cloud và SaaS hàng tháng mà không ảnh hưởng tới vận hành sản xuất.

## 2. Giới hạn Ngân sách theo Phòng ban (Department Budget Limits & Poka-yoke)
Mỗi phòng ban (`departments`) được thiết lập một trần ngân sách tháng cố định (`budget_limit` tính theo USD) trong cơ sở dữ liệu PostgreSQL:
- **Kiểm soát trước khi cấp phát (*Poka-yoke Pre-check*):** Khi nhân sự gửi yêu cầu cấp mới tài nguyên (`POST /api/v1/requests`), hệ thống tự động tính `current_spend + estimated_monthly_cost`. Nếu vượt quá `budget_limit` của phòng ban, API tự động chặn với mã lỗi **`422`** và thông báo lý do rõ ràng.
- **Giới hạn cấu hình Sandbox tự phục vụ (*Self-service Guardrails*):** Mọi yêu cầu cấp phát sandbox qua cổng `[H]` không được vượt quá **`4 vCPU`**, **`4096 MB RAM`** và thời hạn tối đa **`14 ngày`** (`ttl_days <= 14`).
- **Phê duyệt giấy phép SaaS chi phí cao:** Các yêu cầu cấp license SaaS có đơn giá từ **`$15.00/user/tháng`** trở lên (tham chiếu `saas_catalog.csv`, ví dụ GitLab Premium `$29`, Figma Organization `$45`, GitHub Enterprise `$21`, JetBrains `$28.90`, Zoom Business `$21.99`, Datadog Pro `$15`) bắt buộc phải ghi rõ mục đích công việc và được Trưởng nhóm (`Lead`) phê duyệt.

## 3. Quy tắc Xử lý Máy chủ Cloud/VM Nhàn rỗi (`CPU < 5%` trong `14 ngày`)
Hệ thống thu thập dữ liệu đo lường (`telemetry_metrics`, chuẩn hóa từ Azure Public Dataset) và đối chiếu đơn giá thực từ `cloud_pricing.csv` (`monthly_price = hourly_price * 730`).

Một máy chủ hoặc VM được phân loại là **tài nguyên lãng phí / nhàn rỗi (*Idle / Zombie VM*)** khi thỏa mãn điều kiện:
- Chỉ số `cpu_utilization_percent` trung bình duy trì **dưới 5% (`< 5% CPU`)** liên tục trong tối thiểu **14 ngày** (`14 consecutive days`).
- Không nằm trong danh sách ngoại lệ dự phòng thảm họa (*Cold Standby DR*) đã được phê duyệt bằng văn bản.

### Hành động bắt buộc theo ngưỡng tải CPU:
1. **Tắt và Thu hồi hoàn toàn (`TERMINATE_IDLE`):** Áp dụng khi mức CPU trung bình **dưới `2.0%`** liên tục 14 ngày và không có đỉnh tải tương tác đáng kể. Thu hồi giúp tiết kiệm **100% chi phí tháng** của máy đó.
2. **Hạ cấu hình (`RIGHTSIZE_DOWN`):** Áp dụng khi mức CPU trung bình từ **`2.0%` đến dưới `5.0%`** trong 14 ngày. Ví dụ: hạ từ gói `Standard_D13_v2` (8 vCPU, 56 GB RAM, `$540.93/tháng`) xuống `Standard_D12_v2` (4 vCPU, 28 GB RAM, `$270.83/tháng`) hoặc `Standard_A2` (2 vCPU, 3.5 GB RAM, `$87.60/tháng`) để tiết kiệm tối thiểu **50% chi phí**.

## 4. Quy tắc Thu hồi Bản quyền SaaS Không sử dụng (`> 30 ngày`)
Để tránh lãng phí ngân sách cho các ghế phần mềm trả phí (*Seat Waste*), mọi license SaaS được cấp phát phải tuân thủ chu kỳ kiểm soát 30 ngày:
- **Mốc cảnh báo ngày 21:** Nếu người dùng không phát sinh lần đăng nhập SSO/OIDC hoặc hoạt động nào trong 21 ngày liên tiếp, hệ thống gửi nhắc nhở xác nhận nhu cầu qua kênh chat/email.
- **Mốc thu hồi ngày > 30:** Nếu bản quyền SaaS **không được sử dụng quá 30 ngày (`> 30 days` inactivity)**, FinOps AI đề xuất **thu hồi (`REVOKED`)** hoặc chuyển về kho dùng chung (`AVAILABLE`) để cấp cho nhân sự khác.

## 5. Quy trình Phê duyệt Human-in-the-Loop
Mọi đề xuất tối ưu chi phí do **`plugin-finops-ai`** tạo ra đều phải:
1. Tính toán số tiền tiết kiệm (`estimated_monthly_savings`) bằng logic xác định trên PostgreSQL và `cloud_pricing.csv` / `saas_catalog.csv` (không để LLM tự đoán số học).
2. Trích dẫn đúng tên quy chế và điều khoản vi phạm.
3. Chờ người dùng có vai trò `FinOps` hoặc `IT_Admin` bấm xác nhận thực thi (`POST /api/v1/finops/execute/{rec_id}`) trước khi thu hồi tài nguyên thực tế.
