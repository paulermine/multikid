# Quyền riêng tư của MultiKid

MultiKid là công cụ đồng hành minh bạch cho trẻ em trong phạm vi gia đình hoặc phòng lab có sự đồng ý. Không dùng để theo dõi người lớn, nhân viên hay người không biết mình được giám sát. Việc ghép đôi phải do phụ huynh thực hiện với mã dùng một lần; trẻ phải thấy giao diện hoặc biểu tượng hoạt động. Nếu mất tín hiệu giao diện minh bạch, agent phải dừng giám sát và cưỡng chế.

Ngày rà soát: 14/11/2026. Đây là bản mô tả kỹ thuật cho DoAn01, không thay thế đánh giá pháp lý. Sự đồng ý được ghi ở bước enrollment; nhóm cần xác nhận nội dung thông báo và cách ghi nhận sự đồng ý trước khi dùng ngoài lab.

## Bảng dữ liệu

Sự kiện hoạt động chỉ có đúng bảy trường sau. Khóa hàng và khóa chống trùng là metadata vận chuyển/lưu trữ, không được bổ sung nội dung giám sát vào payload.

| Trường | Mục đích | Thời hạn lưu | Ai xem được |
|---|---|---|---|
| `ts` | Xếp sự kiện vào ngày/tuần; đối chiếu sự cố thời gian | 90 ngày | Phụ huynh sở hữu, chính trẻ, quản trị theo phạm vi được cấp |
| `device_id` | Gán sự kiện đúng thiết bị đã ghép; chống giả mạo | 90 ngày trong sự kiện; hồ sơ thiết bị tới khi thu hồi/xóa | Cùng phạm vi trên |
| `child_id` | Tổng hợp hoạt động đúng trẻ | 90 ngày trong sự kiện; hồ sơ trẻ tới khi xóa | Cùng phạm vi trên |
| `type` | Phân biệt mở/đóng app, DNS, chặn, cảnh báo, khóa, xin/cấp giờ | 90 ngày | Cùng phạm vi trên |
| `subject` | Hiển thị tên tệp ứng dụng hoặc tên miền đăng ký; giải thích quyết định | 90 ngày | Cùng phạm vi trên |
| `duration_sec` | Cộng thời gian sử dụng thực, không tính khi khóa/idle quá 5 phút | 90 ngày | Cùng phạm vi trên |
| `policy_id` | Liên hệ quyết định với phiên bản chính sách | 90 ngày | Cùng phạm vi trên |

Các loại hợp lệ: `app_start`, `app_stop`, `domain_query`, `blocked_app`, `blocked_domain`, `quota_warning`, `locked`, `unlock_request`, `override_granted`. Không thu URL đầy đủ, đường dẫn, chuỗi truy vấn, tiêu đề cửa sổ, phím gõ, ảnh màn hình, âm thanh, webcam hay nội dung trang. Tên miền được rút về miền đăng ký, ví dụ `school.example`, trước khi gửi; bảng phân loại và luật chặn có thể chứa miền con để quyết định tại máy.

| Trường hoặc nhóm dữ liệu quản trị | Mục đích | Thời hạn lưu | Ai xem được |
|---|---|---|---|
| Tên trẻ, tên tài khoản, quan hệ sở hữu | Nhận diện người và giới hạn quyền truy cập | Tới khi xóa hồ sơ | Chủ tài khoản và quản trị được cấp quyền |
| Băm mật khẩu scrypt/Argon2id | Kiểm tra đăng nhập; không lưu mật khẩu gốc | Tới khi đổi mật khẩu/xóa tài khoản | Máy chủ xác thực; không hiển thị |
| Bộ đếm đăng nhập sai, IP và thời điểm khóa tạm | Giới hạn tấn công đăng nhập | 15 phút cho khóa; dữ liệu bảo vệ ngắn hạn theo mã nguồn | Máy chủ; audit theo quyền |
| Băm session và CSRF token | Xác thực phiên và chống thao tác ghi từ trang khác | 12 giờ hoặc đăng xuất | Máy chủ; CSRF token cung cấp cho chính phiên |
| Băm mã ghép đôi, hạn dùng, child ID | Xác nhận phụ huynh và nối đúng trẻ | 10 phút hoặc dùng xong | Phụ huynh tạo mã; máy chủ kiểm tra |
| Fingerprint thiết bị đã băm, device ID, băm access/refresh token | Ghép đôi, xác thực và thu hồi máy | Tới khi thu hồi hoặc token hết hạn | Máy chủ; thiết bị giữ token của mình |
| Khóa HMAC chính sách | Xác minh chính sách khi online/offline | Tới khi thiết bị bị thu hồi | Máy chủ và agent tương ứng; bảo vệ bằng AES-GCM/ACL |
| Quota, lịch, luật app/domain, quiet hours | Áp dụng thỏa thuận sử dụng và giải thích quyết định | Chính sách hiện tại tới khi thay đổi/xóa | Phụ huynh và trẻ được xem |
| Tin nhắn gia đình đã mã hóa | Chuyển lời nhắn giữa phụ huynh và trẻ | 90 ngày hoặc xóa dữ liệu trẻ | Người gửi/nhận trong cùng gia đình |
| Trạng thái ăn/ngủ/chơi/học/ra ngoài và online | Hiển thị thông tin trẻ tự chọn và kết nối hiện tại | Trạng thái gần nhất; xóa khi xóa dữ liệu | Phụ huynh sở hữu và chính trẻ |
| Yêu cầu thêm giờ, quyết định duyệt | Cho trẻ xin phép và biết kết quả | 90 ngày hoặc xóa dữ liệu trẻ | Phụ huynh sở hữu và chính trẻ |
| Lệnh chờ và xác nhận | Giao lệnh khẩn có khả năng thử lại, chống thực hiện hai lần | Lệnh thường 90 ngày; tombstone purge chưa ACK giữ tới khi xác nhận/xử lý xóa tại máy | Phụ huynh, máy chủ, thiết bị đích |
| Audit actor, ts, IP, action, giá trị cũ/mới | Giải trình ai sửa chính sách và vì sao | 90 ngày; yêu cầu xóa dữ liệu có thể giữ biên nhận tối thiểu không chứa hoạt động | Phụ huynh sở hữu, chính trẻ, quản trị theo quyền |
| Batch ID, dấu đã nhận | Chống đếm hai lần khi đồng bộ ngoại tuyến | 90 ngày hoặc xóa dữ liệu trẻ | Máy chủ và agent tương ứng |
| Cache SQLite, hàng đợi và bộ đếm tại máy trẻ | Tiếp tục chính sách và đồng bộ khi mất mạng | Tối đa 90 ngày; xóa qua lệnh purge; cache chính sách tới khi thay thế | SYSTEM và Administrators ghi; giao diện trẻ chỉ nhận dữ liệu được cấp |

Khóa mã hóa máy chủ lấy từ môi trường; không đưa khóa vào source, log hay bản nộp. Cấu hình/token agent nằm trong ProgramData có ACL. Bản sao lưu bên ngoài chương trình phải được quản trị tự mã hóa và xóa theo cùng thời hạn; chương trình không thể xóa một bản sao đã bị sao chép ra ngoài.

## Xóa dữ liệu và giới hạn ngoại tuyến

Nút xóa xóa các dữ liệu hoạt động trên máy chủ và tạo lệnh purge bền vững cho mọi agent của trẻ. Agent xử lý purge trước khi gửi lại hàng đợi cũ, xóa SQLite cục bộ liên quan rồi xác nhận. Dashboard phải báo còn thiết bị chờ xác nhận; khi thiết bị mất mạng không thể cam kết xóa đồng thời tại thời điểm bấm nút. Chỉ coi hoàn tất sau khi tất cả máy nhận lệnh. Thiết bị đã thu hồi không còn xác thực để nhận lệnh; dashboard trả số máy cần xóa cục bộ và không được coi cache trên các máy đó là đã sạch. Agent có thể tự dọn credentials/cache khi nhận lỗi thu hồi; nếu máy mất hoặc không chạy lại phải xử lý/xóa ổ đĩa bằng quy trình quản trị. Tombstone purge chưa được xác nhận không bị retention 90 ngày xóa, để máy offline lâu hơn vẫn nhận yêu cầu trước khi upload.

Tác vụ retention chạy tự động trên server. Cần kiểm thử lại việc xóa toàn bộ bảng có dữ liệu liên quan và không khôi phục từ batch cũ. Không ghi nội dung nhạy cảm vào thông báo lỗi hoặc audit.

## Dành cho em

Bố mẹ và em cùng nhìn thấy em dùng ứng dụng nào, tên website nào và trong bao lâu. Ứng dụng không đọc bài em viết, mật khẩu, ảnh hay nội dung tin nhắn ở ứng dụng khác. Em luôn thấy cửa sổ đồng hành khi việc ghi nhận hoạt động đang chạy.

Đồng hồ cho em biết hôm nay còn bao nhiêu phút. Trước khi hết giờ, em nhận được lời nhắc và có một phút để lưu bài. Nếu cần, em bấm **Xin thêm giờ** hoặc nhắn cho bố mẹ. Khi một ứng dụng hoặc website bị chặn, em được biết lý do. Em cũng được xem bố mẹ đã đổi quy tắc nào.

Dữ liệu hoạt động được xóa sau 90 ngày. Em có thể nhờ bố mẹ bấm **Xóa toàn bộ dữ liệu của con tôi**. Nếu máy đang mất mạng, màn hình cho biết việc xóa trên máy đó đang chờ kết nối. Nút SOS gửi cảnh báo tới gia đình đang kết nối; đây không phải dịch vụ gọi cứu hộ.
