<!-- SPDX-License-Identifier: Apache-2.0 -->
# API Chatbot Hỏi đáp Có Kiểm soát Phân quyền & Lọc PII (`feat/backend-for-chatbot`)

Tài liệu hợp đồng API để kết nối Widget/Trang Chatbot trên `itasset-dxos-frontend` với `itasset-dxos-backend` thông qua Apache APISIX Gateway (`http://localhost:9080`).

## 1. Endpoints
- `GET /api/v1/chatbot/capabilities` — Trả về danh sách chủ đề được phép (`allowed`) và bị từ chối (`denied`) theo vai trò JWT của người gọi (`Staff`, `Lead`, `IT_Admin`, `FinOps`).
- `POST /api/v1/chatbot/ask` — Kiểm tra phân quyền trước khi truy vấn dữ liệu, sau đó lọc sạch toàn bộ PII & đường dẫn kho mã nguồn trước khi trả lời.

### Request (`POST /api/v1/chatbot/ask`)
```json
{
  "question": "Quy định CPU dưới 5% trong 14 ngày là gì?",
  "session_id": "optional-ui-session-id"
}
```

### Response (`200 OK`)
```json
{
  "answer": "[finops_budget_policy.md] ...",
  "allowed": true,
  "intent": "POLICY_QA",
  "access_decision": {
    "decision": "ALLOW",
    "role": "Staff",
    "scope": "public_policy",
    "resource": "policies",
    "reason": "Vai trò 'Staff' được phép truy cập 'policies' ở phạm vi 'public_policy'."
  },
  "sources": ["finops_budget_policy.md"],
  "redactions_applied": 0
}
```

## 2. Cơ chế Bảo vệ 3 Lớp
1. **Phân loại & Quyết định Truy cập (RBAC PDP):** Phân tích câu hỏi thành intent (`POLICY_QA`, `ASSET_STATUS`, `REQUEST_STATUS`, `FINOPS_ANALYTICS`, `USER_OFFBOARDING`, `AUDIT_LEDGER`, `PII_REQUEST`, `REPO_LINK_REQUEST`) và đối chiếu vai trò JWT trước khi mở bất kỳ kết nối CSDL nào.
2. **Cách ly RLS & Ẩn danh SQL:** Mọi truy vấn PostgreSQL đều nạp `apply_rls_context()` (`app.current_role`, `app.current_department_id`) và chỉ trả thống kê tổng hợp, tuyệt đối không `SELECT` cột `email`, `full_name`, `keycloak_sub`.
3. **Bộ lọc Hậu kiểm (`sanitize_output`):** Quét và thay thế mọi email, số điện thoại, CCCD, URL `github.com`/`gitlab.com`/`bitbucket.org` và slug `Olympic-OpenSource/*`, `itasset-dxos-*` bằng `[REDACTED_*]`.

## 3. Gợi ý đấu nối nhanh bên `itasset-dxos-frontend`
Thêm vào `frontend/src/api/endpoints.ts`:
```ts
CHATBOT_CAPABILITIES: '/chatbot/capabilities',
CHATBOT_ASK: '/chatbot/ask',
```
Và gọi qua `apiClient.post('/chatbot/ask', { question })` (Axios đã tự gắn `Authorization: Bearer <token>` gửi qua APISIX `:9080`).
