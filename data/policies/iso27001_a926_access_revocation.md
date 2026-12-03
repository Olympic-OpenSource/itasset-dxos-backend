<!-- SPDX-License-Identifier: Apache-2.0 -->
# Quy chế Thu hồi Quyền Truy cập Khi Chấm dứt Hợp đồng (ISO/IEC 27001 A.9.2.6)

## 1. Mục tiêu và Cơ sở Tiêu chuẩn (Scope & Standard Grounding)
Tài liệu này quy định quy trình bắt buộc nhằm thu hồi hoặc điều chỉnh kịp thời toàn bộ quyền truy cập hệ thống, máy chủ đám mây, container sandbox và bản quyền SaaS khi nhân sự chấm dứt hợp đồng lao động hoặc thay đổi vị trí công tác.

Quy chế được xây dựng dựa trên điều khoản **ISO/IEC 27001:2013 Control A.9.2.6 (*Removal or adjustment of access rights*)**, cập nhật tương ứng **ISO/IEC 27001:2022 Annex A 5.18 (*Access rights*)** và ánh xạ trực tiếp với **NIST SP 800-53 Rev. 5 AC-2 (*Account Management*)**.

## 2. Nguyên tắc Cốt lõi của ISO/IEC 27001 A.9.2.6
Theo **ISO/IEC 27001 A.9.2.6**, quyền truy cập của toàn bộ nhân viên, nhà thầu và người dùng bên thứ ba đối với thông tin và phương tiện xử lý thông tin phải được **thu hồi ngay khi chấm dứt hợp đồng lao động, hợp đồng dịch vụ hoặc thỏa thuận hợp tác**, hoặc được điều chỉnh lại ngay khi thay đổi vai trò.

Các yêu cầu bắt buộc khi chấm dứt quyền truy cập bao gồm:
- **Thu hồi tức thì (*Immediate Revocation*):** Không để tồn tại khoảng trễ giữa thời điểm nhân sự nghỉ việc và thời điểm khóa tài khoản định danh tập trung (Keycloak SSO).
- **Xử lý tài sản liên kết (*Orphaned Asset Handling*):** Toàn bộ máy ảo Cloud, môi trường sandbox và ghế bản quyền SaaS do nhân sự đó nắm giữ phải được chuyển sang trạng thái **vô chủ (`ORPHANED`)** để kiểm tra và thu hồi.
- **Không chia sẻ tài khoản (*No Shared Credentials*):** Mỗi tài sản và phiên đăng nhập phải gắn với một định danh duy nhất (`keycloak_sub`, `user_id`) để đảm bảo truy vết trách nhiệm.

## 3. Các Trường hợp Kích hoạt Bắt buộc (Trigger Events)
Quy trình thu hồi quyền phải được kích hoạt ngay khi phát sinh một trong các sự kiện sau:
- **Nhân sự nghỉ việc / Chấm dứt hợp đồng (*Employee Offboarding / Termination*):** Kích hoạt Kill-switch toàn phần cho tài khoản và toàn bộ tài sản số.
- **Hết hạn hợp đồng cộng tác viên / thực tập sinh (*Contractor Expiry*):** Thu hồi toàn bộ quyền truy cập đúng thời điểm hết hiệu lực.
- **Chuyển đổi phòng ban hoặc vai trò (*Role / Department Transfer*):** Điều chỉnh lại vai trò RBAC (`Staff`, `Lead`, `IT_Admin`, `FinOps`) và `department_id` theo nguyên tắc đặc quyền tối thiểu (*Least Privilege*).

## 4. Quy trình Kill-Switch Tự động trên Nền tảng ITAsset DX-OS
Khi bộ phận Nhân sự (HR) hoặc Quản trị viên CNTT (`IT_Admin`) kích hoạt quy trình nghỉ việc tại endpoint `POST /api/v1/hr/offboard/{user_id}`:

### Bước 1: Khóa định danh và đá phiên tức thì (Keycloak IAM Kill-Switch)
Hệ thống phát sự kiện `hr.employee.offboarded` qua trục điều phối **n8n** tới microservice **`plugin-iam-lifecycle`**. Plugin gọi Keycloak Admin REST API đặt `enabled = false` và thu hồi toàn bộ phiên đăng nhập OAuth2/OIDC đang hoạt động (*Logout all active sessions*) trong vòng dưới 1 phút.

### Bước 2: Đánh dấu tài sản vô chủ (`ORPHANED`) trong PostgreSQL
Trong cùng chuỗi giao dịch, trạng thái người dùng được cập nhật thành `users.is_active = false`. Toàn bộ tài sản (VM, sandbox container, SaaS license) có `assigned_to = user_id` lập tức chuyển sang trạng thái **`ORPHANED`** để ngăn phát sinh chi phí ngầm (*Cloud Waste*) và loại bỏ rủi ro **Shadow IT**.

### Bước 3: Niêm phong sổ cái bất biến SHA-256 (`asset_audit_trail`)
Mọi thao tác khóa tài khoản và chuyển trạng thái `ORPHANED` đều được ghi nhận nối tiếp vào bảng `asset_audit_trail` dưới dạng *append-only* với chuỗi băm mật mã **`prev_hash -> current_hash` (SHA-256)**. Kiểm toán viên có thể xác minh tính toàn vẹn bất kỳ lúc nào qua `GET /api/v1/audit/verify`.

### Bước 4: Cảnh báo và Thu hồi tài sản (`ORPHANED -> REVOKED`)
Workflow `02_dxos_alert_dispatcher` gửi thẻ cảnh báo đỏ qua kênh chat vận hành (Telegram/Discord). Quản trị viên `IT_Admin` hoặc `FinOps` thực hiện chuyển giao tài sản cần thiết cho người kế nhiệm hoặc thu hồi dứt điểm (`REVOKED`) trong vòng tối đa 24 giờ.

## 5. Bảng Chuẩn SLA Tuân thủ (Compliance SLA Matrix)
| Hạng mục kiểm soát | Tiêu chuẩn tham chiếu | Thời hạn thực thi tối đa | Trạng thái mục tiêu |
|---|---|---|---|
| Khóa tài khoản Keycloak & hủy phiên OIDC | ISO/IEC 27001 A.9.2.6 / NIST AC-2 | Tức thì (`<= 1 phút`) | `enabled = false`, `is_active = false` |
| Gắn cờ tài sản Cloud/SaaS của người nghỉ | ISO/IEC 27001 A.9.2.6 | Tức thì (`<= 1 phút`) | `assets.status = 'ORPHANED'` |
| Thu hồi hoặc bàn giao tài sản `ORPHANED` | Quy chế FinOps & Shadow IT | Trong vòng `<= 24 giờ` | `REVOKED` hoặc bàn giao chủ sở hữu mới |
| Ghi nhận bằng chứng kiểm toán | NIST AC-2(4) | Đồng thời khi xử lý | Lưu hợp lệ trên `asset_audit_trail` (SHA-256) |
