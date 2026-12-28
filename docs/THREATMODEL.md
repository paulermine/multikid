# Mô hình mối đe dọa MultiKid

Phạm vi nghiệm thu hiện tại: guest Windows 10 x64, service SYSTEM, UI phiên người dùng, LAN/VPS lab và trình duyệt phụ huynh. Trẻ dùng tài khoản Standard User. Phụ huynh là người có quyền quản lý trẻ và biết phần mềm đang hoạt động. Quản trị viên hệ điều hành hoặc người có quyền vật lý đầy đủ vẫn có thể vượt kiểm soát; không coi đây là DRM.

Tài sản: thời gian còn lại, chính sách, token, dữ liệu hoạt động tối thiểu, tin nhắn, audit và quyền biết mình được quản lý. Ranh giới tin cậy: UI/service localhost có token, agent/server TLS có pin, browser/server cookie và CSRF, tenant/query ownership, OS/SQLite ACL.

| ID | STRIDE | Tác nhân và tình huống | Kiểm soát | Kiểm chứng và giới hạn |
|---|---|---|---|---|
| T01 | S | Trẻ tự gửi `id:0` hoặc child ID của anh chị để giả phụ huynh | Ràng buộc socket với session/token đã xác thực; đối chiếu ID trong mọi frame; RBAC dispatcher | Unit/integration từ chối spoof và dùng sai vai trò |
| T02 | S | Người ngoài thử mã ghép hoặc dùng mã đã hết hạn | Mã 8 ký tự ngẫu nhiên, 10 phút, dùng một lần, hash trong DB; rate limit IP | Test hết hạn, dùng hai lần, không có parent session |
| T03 | T | Trẻ sửa cache policy hoặc quota trong ProgramData | HMAC canonical JSON, phiên bản, ACL SYSTEM/Admin; counter bền vững; kiểm tra rollback | Unit signature/monotonic; kiểm thử ACL Windows còn cần chạy thực tế |
| T04 | T | Trẻ lùi đồng hồ 3 giờ để lấy thêm quota | Monotonic elapsed; đối chiếu server; không reset ngày khi đồng hồ lùi; quota_warning clock_adjustment | Mô phỏng clock unit; phép thử đổi giờ Windows chờ |
| T05 | R | Phụ huynh phủ nhận thay lịch hoặc thêm lệnh khóa | Audit actor, thời gian UTC, IP và old/new; trẻ đọc được audit | Test policy/command write có audit; admin máy chủ vẫn có thể sửa DB ngoài hệ thống |
| T06 | I | Người cùng LAN chặn đọc hay thay gói agent/server | TLS >=1.2, certificate pin SHA-256, không tắt verification trong chế độ dùng thật | Sai pin phải từ chối; HTTPS Windows/lab cần nghiệm thu |
| T07 | I | Parent A đoán child/device ID của Parent B | Điều kiện sở hữu ngay trong query, không dựa việc ẩn nút; device chỉ đọc chính trẻ | Test IDOR cho policy/reports/audit/commands/enrollment |
| T08 | I | Mất DB hoặc bản sao lưu làm lộ tin nhắn/tên nhạy cảm | AES-GCM với khóa môi trường; băm token; không log secrets | Kiểm tra DB không có plaintext nhạy cảm; lộ cả DB và khóa vẫn giải mã được |
| T09 | D | Client gửi JSON lỗi, frame lớn, spam SOS/tin nhắn | Giới hạn frame/body, validation, rate limit, message length, exception cô lập | Test dữ liệu lỗi; đo stress riêng; chưa tuyên bố chống DDoS |
| T10 | E | Trẻ kết thúc UI/service, đổi DNS, dùng VPN hoặc Safe Mode | Tài khoản Standard User, service recovery, dừng giám sát khi mất UI; giải thích đường vòng và Windows policy tùy chọn | M3 nêu rõ DNS không khống chế VPN/USB/admin; không chạy chế độ ẩn |
| T11 | I E | Người dùng lạm dụng sản phẩm làm stalkerware để theo dõi người lớn | Không hidden mode; giao diện/biểu tượng bắt buộc; dừng khi không hiển thị; enrollment có consent; không keylog/screenshot/full URL | Đóng UI phải dừng; quy trình triển khai cần người thật xác nhận đồng ý và mục đích |
| T12 | T | Agent gửi lại batch cũ để cộng hai lần hoặc khôi phục dữ liệu sau xóa | Unique idempotency theo device+batch, ownership từng event, purge trước upload, ACK lệnh idempotent | Integration replay và purge; thiết bị offline chưa xác nhận phải hiển thị pending |
| T13 | S T | Web độc hại gọi API bằng cookie phụ huynh | Secure HttpOnly SameSite=Lax; CSRF token mọi ghi; kiểm Origin WS; không token trên URL | Test thiếu/sai CSRF và Origin; local HTTP chỉ bật lab rõ ràng |
| T14 | E | Thiết bị bị gỡ dùng refresh token để trở lại | Thu hồi thiết bị; kiểm revoked trên access, refresh, WS và heartbeat; rotate refresh | Test token cũ sau revoke; socket phải đóng hoặc từ chối frame tiếp theo |
| T15 | I | Domain đầy đủ/URL chứa thông tin học tập lọt vào báo cáo | Chuẩn hóa miền đăng ký tại agent và server, chỉ đúng 7 field sự kiện; không thu title/path/query | Test URL/path bị loại hoặc chuẩn hóa; không coi cơ sở dữ liệu suffix giản lược là đầy đủ |

## Checklist ASVS theo phạm vi lab

Checklist dưới đây diễn đạt mục tiêu kiểm tra; không tuyên bố chứng nhận ASVS và không gán số điều khoản khi chưa đối chiếu phiên bản chính thức.

- [ ] Xác thực: mật khẩu tối thiểu 10 ký tự, hash có salt scrypt/Argon2id, khóa 15 phút sau 5 lần sai, rate limit IP.
- [ ] Phiên: 12 giờ, random token đủ entropy, cookie HttpOnly/Secure/Lax, logout thu hồi phía server.
- [ ] Phân quyền: parent/child-view/admin, ownership trong query, token thiết bị không trở thành phiên parent.
- [ ] API: kiểm kiểu/kích thước, từ chối action sai role, không tin sender ID client khai báo.
- [ ] CSRF và WebSocket: mọi thao tác ghi kiểm token, WS kiểm Origin/session trước khi đăng ký.
- [ ] Mã hóa: TLS >=1.2, pin agent bắt buộc, AES-GCM khóa môi trường, không hardcode bí mật.
- [ ] Lưu trữ: SQLite WAL, ACL ProgramData, không ghi URL đầy đủ, retention 90 ngày.
- [ ] Xóa: server xóa ngay; purge bền vững từng agent; không replay dữ liệu đã xóa.
- [ ] Audit: actor/ts/IP/old/new và trẻ có quyền xem; không ghi token/mật khẩu.
- [ ] Vận hành: không stack trace tới client; dịch vụ có recovery; pin rotation có hướng dẫn; backup có chính sách.
- [ ] Chống lạm dụng: mất giao diện phải dừng; không silent mode; thông báo/đồng ý trước enrollment.

Đánh dấu từng dòng bằng log và test tương ứng sau lượt nghiệm thu cuối. Không đánh dấu dựa trên tài liệu thiết kế đơn thuần.
