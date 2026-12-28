# Bộ phân loại và dữ liệu DNS an toàn

`categories.csv` có 232 hàng duy nhất và sáu nhóm: `educational`, `entertainment`, `social`, `games`, `age_restricted`, `unclassified`. Đây là seed thủ công cho lab, không phải hệ thống chứng nhận độ tuổi của website. Chưa thực hiện rà soát nội dung trực tuyến. Cột `source` phân biệt miền công khai với fixture mô phỏng.

Chính sách mặc định 6–11 tuổi: cho phép giáo dục/giải trí/chưa phân loại; chặn mạng xã hội/trò chơi/nhóm mô phỏng không phù hợp lứa tuổi. Phụ huynh cần rà soát và điều chỉnh trước khi dùng thật. Các nền tảng nội dung do người dùng tạo như YouTube không bảo đảm phù hợp chỉ nhờ tên miền; SafeSearch và DNS cũng không lọc được mọi nội dung trong cùng một miền.

50 hàng `age-restricted-NN.example` là miền trung tính dành riêng để thử quyết định chặn, không có nội dung người lớn. Không có truy cập tới nội dung người lớn trong quy trình kiểm thử. Bộ fixture không thay thế nghiên cứu một cơ sở dữ liệu phân loại thực tế; bảng báo cáo phải nói rõ tỷ lệ miền mô phỏng.

`dns_blocked50.csv`: đúng 50 miền mô phỏng phải bị rule engine chặn (và các miền con). `dns_education20.csv`: 20 miền giáo dục công khai dùng kiểm tra không chặn nhầm. Đánh giá allow/block cần dựa trên quyết định chính sách, không coi NXDOMAIN thật từ upstream là lỗi của bộ lọc. Trước đo phân giải DNS thật, xác minh miền giáo dục còn hoạt động và ghi resolver, thời điểm, cache warm/cold.

Đích DoAn01: ít nhất 48/50 quyết định chặn thành công và 0/20 chặn nhầm. Test engine chỉ chứng minh logic; phải chạy lại qua DNS proxy Windows 127.0.0.1:53, nslookup và trình duyệt để nghiệm thu mạng. Không tự gọi một kết quả offline là tỷ lệ chặn DNS thực tế.
