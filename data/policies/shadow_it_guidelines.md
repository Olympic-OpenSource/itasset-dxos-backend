<!-- SPDX-License-Identifier: Apache-2.0 -->
# Hướng dẫn Nhận diện & Xử lý Shadow IT (Shadow IT Governance Guidelines)

## 1. Khái niệm Shadow IT và Mục đích Kiểm soát
**Shadow IT** là toàn bộ hạ tầng máy chủ, container, dịch vụ đám mây hoặc tài khoản phần mềm SaaS được tạo lập, sử dụng hoặc tiếp tục duy trì trong doanh nghiệp **nằm ngoài quy trình phê duyệt, kiểm soát định danh (Keycloak) và giám sát chi phí tập trung**.

Shadow IT gây ra hai rủi ro lớn: **lỗ hổng an ninh mạng** (tài khoản không bị khóa khi nhân sự nghỉ việc, không được vá lỗi) và **rò rỉ ngân sách** (tài nguyên vô chủ tiếp tục tính tiền hàng tháng).

## 2. Bốn Nhóm Dấu hiệu Nhận diện Shadow IT & Tài sản Vô chủ
Hệ thống **ITAsset & FinOps DX-OS** rà soát liên tục bốn nhóm dấu hiệu sau:

### Dấu hiệu 1: Tài sản gắn với nhân sự đã nghỉ việc (`ORPHANED`)
Máy ảo Cloud, container sandbox hoặc bản quyền SaaS vẫn đang ở trạng thái chạy/cấp phát nhưng chủ sở hữu có `users.is_active = false` (đã qua quy trình Offboarding). Đây là đối tượng ưu tiên xử lý cao nhất theo **ISO/IEC 27001 A.9.2.6**.

### Dấu hiệu 2: Container hoặc Máy ảo không có nhãn quản lý chuẩn
Các container chạy trên Docker Engine không mang nhãn bắt buộc `managed-by=itasset-dxos` hoặc thiếu thông tin `owner` và `expires_at` (thời hạn TTL), khiến `plugin-infra-provisioner` không thể quản trị vòng đời tự động.

### Dấu hiệu 3: Tài nguyên chạy nền không có chủ sở hữu xác nhận (`CPU < 5%`)
Các máy chủ tồn tại dài ngày (`>= 14 ngày`) nhưng mức sử dụng **CPU trung bình dưới 5%** và không có đơn xin gia hạn hợp lệ trên không gian `[P]`. Thường đây là máy test bị bỏ quên sau khi dự án kết thúc.

### Dấu hiệu 4: Công cụ SaaS đăng ký ngoài luồng hoặc bỏ không (`> 30 ngày`)
Phần mềm trả phí được mua bằng thẻ cá nhân/phòng ban không đi qua cổng Self-service `[H]`, hoặc license có trong danh mục nhưng **không ghi nhận lượt đăng nhập quá 30 ngày**.

## 3. Quy trình 4 Bước Xử lý & Thu hồi Shadow IT (H-P-D-I)

### Bước 1: Phát hiện và Phân loại (*Detect & Classify*)
- Với sự kiện nhân sự nghỉ việc: `plugin-iam-lifecycle` lập tức gắn cờ `ORPHANED`.
- Với tài nguyên bỏ quên / quá hạn TTL: `plugin-finops-ai` hoặc bộ quét TTL của `plugin-infra-provisioner` tự động phát hiện và tạo bản ghi khuyến nghị.

### Bước 2: Cảnh báo đa kênh (*Alert via n8n & Chat*)
Hệ thống đẩy cảnh báo tới kênh Telegram/Discord của Quản trị viên (`IT_Admin`), Trưởng nhóm (`Lead`) và đội `FinOps` kèm mã tài sản (`asset_tag`), chi phí tháng (`monthly_cost`) và lý do vi phạm.

### Bước 3: Cách ly hoặc Thu hồi có kiểm soát (*Quarantine / Reclaim*)
- Đối với tài sản `ORPHANED` của nhân sự đã nghỉ: thu hồi quyền truy cập ngay lập tức; sao lưu dữ liệu cần thiết (nếu `Lead` yêu cầu) rồi chuyển sang `REVOKED` trong vòng 24 giờ.
- Đối với sandbox hết hạn TTL: `plugin-infra-provisioner` tự động chạy `docker stop` và `docker rm` trên các container có nhãn `managed-by=itasset-dxos`, đồng thời cập nhật DB thành `REVOKED`.

### Bước 4: Ghi nhận Kiểm toán Bất biến (*Immutable Audit Trail*)
Mọi hành động thu hồi Shadow IT đều tự động sinh bản ghi mới trong bảng `asset_audit_trail` gắn mã băm SHA-256 liên hoàn, đảm bảo 100% minh bạch cho công tác kiểm tra nội bộ và PoF.

## 4. Nguyên tắc Phòng ngừa cho Nhân sự (Best Practices)
- **Luôn xin cấp phát qua Cổng `[H]`:** Mọi nhu cầu môi trường thử nghiệm hoặc phần mềm SaaS phải tạo yêu cầu qua hệ thống để tự động áp dụng kiểm tra ngân sách (`Poka-yoke`) và gắn thời hạn TTL rõ ràng.
- **Không dùng chung tài khoản hoặc tạo server thủ công:** Nghiêm cấm tự ý khởi tạo tài nguyên ngoài quy trình phê duyệt `[P]` khi chưa có phê duyệt của `Lead` hoặc `IT_Admin`.
