# Nghiệm thu Windows 10 x64

Phạm vi chạy lab hiện tại: một guest Windows 10 x64. Trạng thái: chưa thực hiện trên Windows trong lượt làm việc này. Kiểm thử portable, API, TLS và trình duyệt cục bộ được ghi riêng trong `VERIFICATION.md` nếu có. Không đánh dấu các bước dưới đây là đạt chỉ vì unit/integration đã pass.

Dùng máy lab được phép, tài khoản trẻ Standard User, tài khoản phụ huynh/quản trị riêng và dữ liệu gia đình giả. Theo hướng dẫn cài trong `../README.md` và `../agent/README.md`. Định dạng bằng chứng và tên tệp ở [EVIDENCE_CHECKLIST.md](EVIDENCE_CHECKLIST.md); phương pháp M1–M6 ở [Báo cáo kỹ thuật](BaoCaoKyThuatMang.pdf).

| Bước | Thực hiện | Điều kiện đạt cần ghi |
|---|---|---|
| Cài sạch | Cài Python và gói, server HTTPS, agent/service/UI theo README | Hoàn tất trong 15 phút; ghi thời gian và phụ thuộc đã có sẵn |
| Service và ACL | Kiểm service LocalSystem; `icacls` ProgramData; login user trẻ | Trẻ không ghi config/token/cache, không thuộc Administrators; UI chạy phiên user |
| Consent và enroll | Tạo mã 8 ký tự, ghép đúng trẻ; thử lại mã/đợi hết 10 phút | Dùng một lần, hết hạn bị từ chối; UI hiện thông báo minh bạch |
| TLS/pin | Dùng CA và pin đúng; đổi pin và CA sai riêng từng lần | Đúng kết nối; sai bị từ chối trước khi token gửi; không tắt SSL verify |
| Quota | Đặt 3 phút; thêm lượt quota đủ dài để thấy 10/5/1 phút | Đếm thực, cảnh báo hiển thị; grace 60 giây để lưu; khóa đúng hạn |
| Idle và lock | Stopwatch 1 giờ, chèn khóa/idle >300 giây có timestamp | Sai số <=30 giây/giờ; không tính khi khóa hoặc idle quá 5 phút |
| Lịch | Chuyển ô hiện tại của ma trận 7×48 sang cấm | Khóa <=5 giây; timezone và thứ trong tuần đúng |
| Clock rollback | Lùi giờ 3 giờ khi đã dùng quota | Remaining không tăng, quota_warning clock_adjustment được ghi |
| Hash app | Băm executable an toàn, luật block, copy/đổi tên rồi chạy | Cùng hash vẫn nhận ra; process bị kết thúc và UI giải thích |
| DNS 50/20 | Query bộ fixture blocked50 và education20 qua 127.0.0.1:53; UDP/TCP, miền con | >=48/50 chặn, 0/20 chặn nhầm; capture chứng minh quyết định local |
| SafeSearch | nslookup/capture và browser với cache được kiểm soát | Mapping hỗ trợ có hiệu lực; ghi rõ công cụ và kết quả |
| Policy và lệnh | 30 lượt sửa policy và 30 lệnh khóa/cộng giờ | Policy <=60 giây, urgent <5 giây; đo hành động thật bằng clock chung |
| Minh bạch | Đóng/kill/minimize theo trạng thái được hỗ trợ, logoff/switch user | Khi không hiển thị UI/biểu tượng, giám sát/cưỡng chế dừng; DNS restore đúng |
| Reports và audit | Parent/child cùng xem activity, đổi policy, xin/duyệt giờ | Cùng dữ liệu phù hợp quyền; subject không có URL; audit actor/time/IP/old/new |
| Mất mạng | Offline hoạt động, restart rồi reconnect; replay batch | Cache policy, outbox bền, không cộng đôi; policy 7 ngày fail-closed có mô phỏng |
| Server down | Dừng và bật lại server | Timeout/backoff hữu hạn, UI không treo, recovery có thời gian đo |
| Service killed | Standard User thử dừng, admin kill trong lab; quan sát SCM | Phân quyền/recovery đúng; không chạy ẩn nếu UI vắng |
| Purge offline | Xóa trẻ khi một máy offline rồi nối lại | Server xóa; pending tới ACK; purge trước upload; tombstone chưa ACK giữ qua 90 ngày |
| Máy revoked | Thu hồi máy rồi yêu cầu xóa | UI báo cache không được xác nhận sạch; xóa cục bộ/thủ công nếu thiết bị không nhận lệnh |
| Đường vòng | Chín tình huống M3 gồm DNS/DoH/DoT/VPN/IP/SafeMode/USB/session/kill | Ghi actual dù thất bại; nêu biện pháp hoặc rủi ro chấp nhận |
| Hiệu năng | Chạy script M4 idle/busy và baseline/agent | >=30 mẫu mỗi điều kiện; raw CSV, p50/p95 và môi trường |
| Bài nộp | Chụp test log, capture, cập nhật báo cáo, điền tỷ lệ thành viên, quay demo | Video 5–7 phút tiếng Việt; đủ tệp yêu cầu; không bằng chứng giả |

Sau kiểm tra DNS, khôi phục cấu hình adapter theo README nếu gỡ/dừng phần mềm. Chỉ chạy tình huống đổi clock, kill service hoặc boot khác trên máy lab; lưu cấu hình trước thử để khôi phục. Không truy cập hoặc đính kèm miền nội dung người lớn.
