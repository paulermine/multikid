# Khai báo sử dụng AI

Ngày cập nhật: 26/12/2026. Công cụ đã dùng: OpenAI Codex trong ứng dụng Codex desktop và các kỹ năng ECC. Nhóm xác nhận các trách nhiệm chính bên dưới; AI không được tính là thành viên và không thay cho phần tự đánh giá của từng người.

## Phân công do nhóm cung cấp

| Thành viên | Trách nhiệm chính theo xác nhận của nhóm |
|---|---|
| Quân | Giao diện người dùng và báo cáo kỹ thuật. |
| Thi | Các thành phần agent theo nhiệm vụ ban đầu: `main.py` (điểm vào, tạo cửa sổ pywebview và khởi chạy tracker thread), `tracker.py` (vòng lặp lấy cửa sổ hoạt động và URL trình duyệt), `matcher.py` (đối chiếu URL với danh sách hạn chế), `ws.py` (WebSocket, tự kết nối lại, gửi/nhận JSON), `config.json` (`kid_id: 1`, `server_url: "ws://localhost:8000"`). |
| Phú | Phần backend còn lại và video demo. Video chưa nằm trong gói submission hiện tại. |

Danh sách tệp của Thi ở trên ghi theo mô tả phân công ban đầu của nhóm. Cây mã tích hợp hiện tại không có `agent/tracker.py` hoặc `agent/config.json`; có `agent/foreground.py` và `agent/config.example.json`. Bản tích hợp ghi miền đăng ký, không lưu URL đầy đủ, theo yêu cầu quyền riêng tư của DoAn01. Nhóm cần xác nhận cách ánh xạ các trách nhiệm ban đầu sang mã nguồn hiện nộp.

## AI đã hỗ trợ những gì

Codex/ECC đã hỗ trợ đọc và đối chiếu yêu cầu DoAn01, phân tích thiết kế, tích hợp, rà soát bảo mật, gỡ lỗi, sửa mã, bổ sung/chỉnh kiểm thử và soạn/chỉnh tài liệu. Trong quá trình làm việc trên workspace, AI đã trực tiếp hỗ trợ thay đổi một số phần trong agent, server, dashboard, scripts, tests, README, báo cáo và tài liệu nghiệm thu. Vì vậy, sẽ không chính xác nếu khai rằng AI hoàn toàn không tham gia viết hoặc sửa mã/tài liệu.

| Phần | Hỗ trợ AI và ranh giới trách nhiệm |
|---|---|
| Giao diện và báo cáo kỹ thuật của Quân | AI hỗ trợ rà soát tích hợp giao diện, góp ý cấu trúc và chỉnh sửa câu chữ trong tài liệu. Quân là người nhóm xác nhận phụ trách; Quân và nhóm cần đọc lại nội dung cuối và xác nhận phần đóng góp cá nhân. |
| Agent của Thi | AI hỗ trợ phân tích lỗi Windows service/DNS, chỉnh một số phần runtime/installer và kiểm thử. Điều đó không xóa trách nhiệm của Thi đối với phần agent được nhóm giao; nhóm cần xác nhận module ban đầu và tên module trong bản tích hợp. |
| Backend của Phú | AI hỗ trợ rà soát và sửa một số vấn đề tích hợp/backend cùng kiểm thử. Phú cần xác nhận phần mình thực hiện và giải thích được luồng backend trong vấn đáp. |
| Kiểm thử và bằng chứng | AI đã bổ sung/chỉnh một số kiểm thử và chạy bộ test tự động trong môi trường làm việc. Ảnh chụp, PCAP và CSV Windows trong `docs/evidence` được cung cấp trong gói ZIP của nhóm rồi sao chép nguyên trạng; AI không dựng các kết quả đó. Phần bằng chứng còn thiếu vẫn phải được ghi là chưa có. |
| Video demo | AI không quay video demo. Nhóm ghi nhận Phú phụ trách video; tệp video chưa nằm trong gói submission hiện tại. |

AI không tự xác nhận phần trăm đóng góp, họ tên đầy đủ, MSSV hoặc kết quả nghiệm thu thay cho thành viên. Nhóm phải điền các thông tin này sau khi từng người xác nhận. Mỗi thành viên cần kiểm tra, hiểu và chịu trách nhiệm về phần việc mình nhận; các test mô phỏng không thay cho nghiệm thu Windows thật.
