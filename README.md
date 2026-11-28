# CO3094 Assignment 1 — Chat relay + truyền tệp P2P

Ứng dụng chat và truyền tệp: tracker xác thực rồi relay tin riêng, toàn mạng và theo kênh;
tệp đi trực tiếp giữa peer qua TCP. UI dùng HTML/CSS/JS thuần, UDP chỉ dùng cho
presence/discovery.
Chạy trên Linux, macOS hoặc Windows/WSL; **không cần `pip install`** cho runtime.

```text
Browser ──HTTP──> Proxy ──Host──> Peer HTTP
                                  │  HTTP chat relay + long-poll
                                  ▼
Tracker HTTP + UDP presence <──── peer đăng ký / heartbeat
                                  ▲
                                  │  TCP P2P mã hóa (chỉ tệp)
                               Peer nhận
```

## 0. Yêu cầu

- Python **>= 3.12.3** (đã kiểm chứng trên Python 3.12.3, WSL2 Ubuntu).
- Linux/macOS, Windows + WSL2. Không cần root cho peer/tracker/proxy.
- Runtime chỉ dùng thư viện chuẩn. `netifaces` chỉ là phụ thuộc của nhánh raw socket mẫu;
  luồng peer/tracker trong README không dùng nhánh đó.

## 1. Lấy mã và tạo môi trường (tùy chọn)

```bash
git clone <URL_REPO_CUA_BAN> Assignment-1---Computer-Network
cd Assignment-1---Computer-Network
python3 --version
```

Kết quả mong đợi: Python 3.12.3 hoặc mới hơn.

Nếu muốn venv:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Windows PowerShell: `.venv\Scripts\Activate.ps1`.

## 2. Cấu hình hosts cho proxy

Linux/macOS/WSL:

```bash
sudo sh -c 'printf "127.0.0.1 app1.local app2.local\n" >> /etc/hosts'
getent hosts app1.local app2.local
```

Windows (PowerShell quyền Administrator):

```powershell
Add-Content C:\Windows\System32\drivers\etc\hosts "127.0.0.1 app1.local app2.local"
```

Kết quả mong đợi: cả hai hostname phân giải về `127.0.0.1`. Nếu không dùng proxy, bỏ qua
bước này và mở peer bằng địa chỉ `127.0.0.1`.

## 3. Tạo user demo

```bash
python3 scripts/seed_users.py
```

Script tạo `db/users.json` và in thông tin đăng nhập demo
`demo0 / matkhau0`, `demo1 / matkhau1`, `demo2 / matkhau2`.

## 4. Chạy tracker (terminal 1)

```bash
python3 start_tracker.py \
  --server-ip 127.0.0.1 --server-port 9000 --udp-port 9100
```

Kết quả mong đợi: tracker lắng nghe HTTP `127.0.0.1:9000` và UDP `127.0.0.1:9100`.
`--udp-port 9100` chỉ là tham số ví dụ; mặc định của tracker là **9001**.
Kiểm tra nhanh:

```bash
curl -s http://127.0.0.1:9000/ping
```

Kết quả mong đợi: JSON có `"ok": true`.

## 5. Chạy proxy (terminal 2)

```bash
python3 start_proxy.py \
  --server-ip 127.0.0.1 --server-port 8080 \
  --config config/proxy.local.conf
```

Kết quả mong đợi: proxy lắng nghe `127.0.0.1:8080`; `app1.local` đi peer cổng 9001,
`app2.local` đi peer 9002/9003.

## 6. Chạy peer (terminal 3, 4, 5)

Mỗi lệnh chạy trong một terminal riêng, cùng thư mục dự án:

```bash
python3 start_peer.py --ip 127.0.0.1 --http-port 9001 --p2p-port 8001 \
  --tracker-url http://127.0.0.1:9000
python3 start_peer.py --ip 127.0.0.1 --http-port 9002 --p2p-port 8002 \
  --tracker-url http://127.0.0.1:9000
python3 start_peer.py --ip 127.0.0.1 --http-port 9003 --p2p-port 8003 \
  --tracker-url http://127.0.0.1:9000
```

Kết quả mong đợi: cả 3 peer trả `{"ok": true}` tại `/ping`, ví dụ:

```bash
curl -s http://127.0.0.1:9001/ping
```

Mở trình duyệt:

- Cách proxy: `http://app1.local:8080` và `http://app2.local:8080`.
- Cách trực tiếp: `http://127.0.0.1:9001`, `http://127.0.0.1:9002`,
  `http://127.0.0.1:9003`.
- Dùng thêm tab ẩn danh nếu muốn đăng nhập nhiều user trên cùng host.

### Đăng nhập demo từ một địa chỉ

Sau khi tracker và ba peer đã chạy trên các cổng ở trên, mở thêm terminal:

```bash
python3 start_demo_login.py
```

Mở `http://127.0.0.1:9010` trong ba tab và đăng nhập bằng ba tài khoản khác nhau.
Trang chung chuyển `demo0` sang cổng 9001, `demo1` sang 9002 và `demo2` sang 9003
sau khi peer xác thực mật khẩu. Trang chỉ phục vụ trên loopback để demo cục bộ.

## 7. Kịch bản dùng thử 6 bước

1. Mở cả ba địa chỉ peer và đăng nhập lần lượt bằng `demo0`, `demo1`, `demo2`.
2. Kiểm tra hai tài khoản còn lại xuất hiện trong danh sách Online.
3. Từ `demo0`, gửi tin riêng cho `demo1` và kiểm tra `demo2` không nhận tin đó.
4. Chọn **Tất cả**, gửi broadcast; các peer còn lại nhận đúng một lần.
5. Tạo kênh, tham gia từ peer khác, gửi tin trong kênh; chỉ thành viên nhận.
6. Gửi tệp từ `demo0` sang `demo1`, xem tiến độ rồi bấm link để tải và kiểm tra.

Kết quả mong đợi: chat hiển thị realtime bằng long-poll; file có progress và tải được;
không có WebSocket hay framework JS ngoài.

## 8. Chạy kiểm thử và kiểm tra chất lượng

```bash
python3 -m unittest discover -s tests
python3 scripts/check_style.py
python3 scripts/audit_constraints.py
python3 scripts/simulate.py --peers 10
python3 scripts/simulate.py --peers 20
```

Kết quả mong đợi:

- `unittest`: **149 test OK**, 1 skip broadcast best-effort.
- `check_style`: `PASS` trên 30 file được audit, 0 vi phạm.
- `audit_constraints`: `PASS (0 failures)` và đủ 7 route bắt buộc.
- `simulate`: `PASS` cho N=10 và N=20, kiểm đúng tập người nhận và xác nhận tracker
  không ghi nội dung chat vào log.

Smoke test nhanh:

```bash
python3 -m unittest tests.test_simulate_smoke -v
```

## 9. Cấu hình chính

| Biến / hằng | Mặc định | Ý nghĩa |
|---|---:|---|
| `TRACKER_USERS` | `db/users.json` | Đường dẫn user store của tracker |
| `SESSION_TTL` | `1800` | TTL cookie tracker (giây) |
| `PEER_TTL` | `15` | Peer online TTL trên tracker |
| `HB_INTERVAL` | `5` | Chu kỳ UDP heartbeat (giây) |
| `PING_INTERVAL` | `20` | Chu kỳ PING P2P (giây) |
| `PING_TIMEOUT` | `30` | Thời gian chờ PONG trước khi đóng |
| `MAX_FILE` | `50 MiB` | Giới hạn upload |
| `CHUNK_SIZE` / `WINDOW` | `64 KiB` / `8` | Chunk file và cửa sổ ACK |

## 10. Sự cố thường gặp

- **Cổng bận:** đổi `--http-port`, `--p2p-port`, `--server-port`, `--udp-port`.
- **`app1.local` không vào được:** kiểm tra hosts; dùng trực tiếp `127.0.0.1:9001`.
- **Cookie/tab:** mỗi peer dùng cookie riêng; dùng tab ẩn danh để tránh đè phiên.
- **WSL không có root/raw socket:** đã chọn socket TCP chuẩn; không cần chạy `start_backend.py`.
- **401:** chưa đăng nhập hoặc cookie hết hạn; đăng nhập lại.
- **404 khi chat:** người nhận chưa online; kiểm tra tracker `/get-list`.
- **502 khi gửi tệp:** peer đích không kết nối TCP được hoặc tracker không truy cập được.
- **UDP broadcast không chạy:** discovery unicast vẫn hoạt động; test broadcast sẽ skip.

## 11. Cấu trúc chính

- `apps/tracker.py` — tracker HTTP API + UDP presence.
- `apps/peer.py` — peer HTTP API cho UI/chat/file.
- `core/` — auth, tracker state, file transfer, presence.
- `p2p/` — frame, PeerNode/PeerConnection, secure channel.
- `daemon/` — StreapRous framework đã sửa tối thiểu.
- `www/`, `static/` — UI một trang, JS client-only.
- `scripts/` — seed user, simulate, style, audit, sniff demo.
- `tests/` — unit + integration + process resilience.
- `docs/` — `PROTOCOL.md`, `DESIGN.md`, `DECISIONS.md`.
  `ROADMAP.md`, `AUDIT.md`.

## 12. Code of ethics

Mã nguồn dùng cho mục đích học tập CO3093/CO3094. Không sao chép bài của nhóm khác,
không dùng thư viện ngoài chưa được duyệt, không log mật khẩu/cookie/nội dung chat/dữ liệu
tệp/khóa/nonce. Khi dùng lại
ý tưởng hoặc đoạn mã tham khảo, ghi nguồn rõ trong báo cáo. Xem `LICENSE`.
