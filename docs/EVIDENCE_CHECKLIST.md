# Bằng chứng cần thu trên Windows

Lưu trong `docs/evidence/` sau khi chạy. Mỗi tệp kết quả phải kèm điều kiện đo và build nguồn. Không tạo tệp trống có tên như bằng chứng thật.

| Tệp dự kiến | Nguồn tạo | Điều kiện đạt |
|---|---|---|
| test-results.png và test-results.txt | Chạy suite trong môi trường đúng | >=15 unit, >=5 integration; không bỏ qua lỗi không giải thích |
| dns-blocked.pcapng và dns-blocked.png | Wireshark loopback/network | Query/response transaction đúng, chặn trước upstream |
| dns-acceptance.csv | 50 blocked fixtures và20 education qua agent | >=48/50 chặn, 0/20 chặn nhầm |
| dns-agent.csv và dns-baseline.csv | Script M4 | >=30 mẫu mỗi điều kiện, cùng bộ miền và cache policy |
| cpu-idle.csv và cpu-busy.csv | Script M4 psutil | >=30 mẫu mỗi điều kiện, ghi PID và tải |
| policy-latency.csv và urgent-latency.csv | Timestamp end-to-end thực tế | >=30 mẫu, giới hạn60s/5s, phương pháp clock rõ |
| bypass-results.md | M3 chín kỹ thuật | Expected, actual, quyền tài khoản, ảnh, biện pháp |
| recovery-results.md | M5 ba sự cố | Expected, actual, elapsed recovery và trạng thái outbox |
| clock-rollback.png | Lùi3giờ và đối chiếu bộ đếm | Remaining không tăng và có warning |
| acl-service.png | Windows service + icacls | SYSTEM service; child Standard User; ProgramData chỉ admin/SYSTEM ghi |
| safesearch.png | nslookup + browser | DNS mapping và kết quả trình duyệt |
| purge-offline.png | Xóa khi một máy offline | Pending hiển thị; cache cũ không hồi sinh sau reconnect |
| consent-visible-ui.png | Enrollment + mất UI | Consent rõ và mất UI dừng giám sát |

Đặt `demo/video.mp4` khi có bản quay thật 5–7 phút có tiếng/phụ đề Việt. Bản báo cáo hiện có phần trăm đóng góp để nhóm xác nhận, không tự điền dựa trên lượng mã AI tạo.
