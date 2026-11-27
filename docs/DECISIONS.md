# DECISIONS — Nhật ký quyết định

Mọi quyết định thiết kế từ nay ghi vào đây. Nguồn: giảng viên / nhóm / ràng buộc đề.

| Ngày | Quyết định | Nguồn | Ảnh hưởng |
|---|---|---|---|
| 2026-11-08 | Reliable file transfer trên TCP/`streaprous_socket` là **chấp nhận được**. | Giảng viên | Bỏ lớp reliable UDP; file dùng TCP + framing/chunking/sha256. |
| 2026-11-08 | **Chỉ dùng thư viện chuẩn**; không dùng `cryptography` hay bất kỳ gói ngoài nào. | Giảng viên | AEAD stdlib (`hmac` + `hashlib`, encrypt-then-MAC) là bản cài **chính thức**; runtime 0 gói ngoài. |
| 2026-11-09 | File qua **TCP**; heartbeat + discovery qua **UDP**. | Đề Assignment 1 mục 6; giảng viên đã chấp nhận TCP cho file | Giữ TCP cho file; thêm UDP presence cổng 9001 ở B8; tracker cấp `hb_key`. |
| 2026-11-28 | Chat phải đi qua tracker; file vẫn P2P TCP. | Yêu cầu Mốc 5 và quyết định TCP cho file | Tracker relay direct/all/channel; peer long-poll queue; AEAD chỉ còn bảo vệ file P2P. |

## B2 — Môi trường & kênh P2P

| Hạng mục | Kết quả |
|---|---|
| OS | WSL2 Ubuntu 24.04 (`microsoft-standard-WSL2`) |
| Python | 3.12.3 |
| Root | `uid=1000` — **không phải root** |
| Firewall | có `iptables`, không có `pfctl` |
| netifaces | có sẵn; là phụ thuộc của code mẫu khoa cấp; **không chặn** localhost |
| Kênh P2P | **socket TCP chuẩn** — thăm dò raw: N/A vì không root/WSL; không đổi firewall |

## B2 — Sửa framework (đối chiếu `git diff ab9bfcc`)

| File:hàm | Trước → Sau | Lý do |
|---|---|---|
| `daemon/backend.py:run_backend` | `raise ValueError` → `run_backend_standard(...)` | localhost không đi nhánh raw/root |
| `daemon/request.py:extract_request_line` | trả `(None,None)` → `(None,None,None)` | `prepare` unpack 3 giá trị |
| `daemon/request.py:prepare` | `_raw_headers=None` → parse `fetch_headers_body` | tránh `None.split`; có header/body |
| `daemon/httpadapter.py:handle_client` | hook TODO → gọi `req.hook`, trả JSON 200 | route app phải chạy |
| `start_sampleapp.py` | default `0.0.0.0` → `127.0.0.1` | chạy localhost không cần root |
| `apps/sampleapp.py` | thêm `GET /ping` + `import time` | route handshake |

Tổng sửa framework: ~29 dòng. Không viết lại module.

## Ghi chú kỹ thuật

- netifaces là phụ thuộc của code mẫu, không phải gói nhóm thêm; đã cài; không chặn localhost.
- Chưa sửa: parse body theo `Content-Length` (B3/B7), static CSS/images (B5), proxy (B6).

## B3 — Login cookie + tracker

- Cookie mặc định `tracker_session` (env `TRACKER_COOKIE`), TTL 1800s
  (env `SESSION_TTL`), gia hạn mỗi lần dùng.
- Mật khẩu: `hashlib.scrypt` (n=2^14, r=8, p=1) + salt 16B;
  lưu `scrypt$n$r$p$salt$hash`; so sánh `compare_digest`.
- `/add-list` chỉ nhận `type="channel"`; tạo kênh idempotent, trả members;
  hiện không có trường hợp 409 thật.
- `/get-list` trả `{"peers": [...]}` (object bọc list).
- IP peer lấy từ `addr[0]`; header `x-client-ip` do client gửi bị xóa
  trước khi chèn IP thật.
- `db/*.json` đã ignore; không commit user/hash thật.
- **Backend hiện trả `Connection: close`; B5 (SSE) cần giữ kết nối mở
  -> xử lý lúc B5.**

### Sửa framework B3 (đối chiếu `git diff 45b6a3f`)

| File:hàm | Trước → Sau | Lý do |
|---|---|---|
| `daemon/httpadapter.py:handle_client` | `recv(1024)` → đọc header + body theo `Content-Length` | body JSON bị cắt khi TCP chia gói |
| `daemon/httpadapter.py:_hook_response` | chỉ 200 JSON → tuple `(status, body, headers)` | trả 400/401/409 + Set-Cookie/WWW-Authenticate |
| `daemon/httpadapter.py:handle_client` | không có IP nguồn → chèn `x-client-ip` sau khi xóa header giả | chống giả mạo IP |

- **B3: giữ nguyên +34 dòng sửa framework** — cần đọc body theo
  `Content-Length`, tuple response và chèn IP nguồn; tách helper không
  giảm tổng code nên không làm.

## B4/B5 — Chat relay tại tracker

- **Rubric 5:** API trình duyệt `/send-peer` và `/broadcast-peer` giữ nguyên, nhưng peer
  gửi nội dung đến `POST /relay`. Tracker lấy sender từ cookie, chọn direct/all/channel và
  xếp hàng đúng một lần cho từng người nhận. Peer nhận long-poll `/relay-inbox`, sau đó ghi
  vào kho tin ring 500 để `/inbox` của browser tiếp tục hoạt động.
- Chat cần tracker hoạt động; không còn fallback gửi `MSG` P2P.
- `/get-channels` chỉ trả kênh mà người gọi là thành viên.
- Test in-process dùng `create_peer_app(node)`; tracker + 3 peer chạy
  thread, tắt bằng `node.stop()`.
- Tracker xử lý plaintext chat nhưng log HTTP chỉ giữ method/path/địa chỉ, không giữ body,
  cookie hay header.

## B5 — UI tối thiểu + long-poll

- **R9 chỉ trọn khi B7 thêm progress bar**; B5 chỉ chừa `#file-panel` rỗng.
- `MSG.to`: direct = username; broadcast (kênh/all) = null; bên nhận bỏ
  nếu `to` khác null và khác mình.
- `/inbox?since=&wait=` long-poll dùng `threading.Condition`;
  `stop()` đánh thức handler đang chờ.
- UI 1 trang, JS thuần, `textContent`, không CDN/framework/WebSocket.
- Query string đưa tới handler qua header nội bộ `x-query`.

### Sửa framework B5 (đối chiếu `git diff`)

| File:hàm | Trước → Sau | Lý do |
|---|---|---|
| `daemon/request.py` | chưa có query → tách `?`, lưu `self.query` | long-poll `?since=&wait=` |
| `daemon/httpadapter.py:handle_client` | không có query → chèn `x-query` | handler đọc query |
| `daemon/response.py:build_content` | ghép `static/static/...` → bỏ tiền tố `static/` | phục vụ `/static/...` |
| `daemon/response.py:build_response` | `text/javascript` rơi 404 → thêm nhánh | phục vụ JS |
| `daemon/response.py:prepare_content_type` | `text/javascript` rơi nhánh lỗi → thêm `javascript` | MIME JS |

Tổng sửa framework B5: **14 dòng thêm / 3 xóa (≤15)**.

## B6 — Proxy + Host routing

- **B6 là yêu cầu CO3094, không tính rubric riêng**; chỉ round-robin
  backend stateless; tracker vẫn 1 bản.
- `daemon/proxy.py`: accept loop thread, đọc body theo Content-Length,
  Host lạ → 404, thiếu Host/rác → 400, backend lỗi → 502,
  round-robin có lock.
- `start_proxy.py` thêm `--config`; thêm `config/proxy.local.conf`.
- `tests/test_proxy.py`: 7 test, backend giả stdlib.

### Sửa proxy B6

| File:hàm | Trước → Sau | Lý do |
|---|---|---|
| `daemon/proxy.py:run_proxy` | accept loop TODO → thread/connection | chạy thật |
| `daemon/proxy.py:resolve_routing_policy` | biến `value` undefined → list + lock counter | round-robin |
| `daemon/proxy.py:handle_client` | recv 1024, thiếu Host → NameError | đọc đủ body, 400/404/502 |
| `daemon/proxy.py:forward_request` | lỗi → 404, str encode | bytes, lỗi → None → 502 |
| `start_proxy.py:parse_virtual_hosts` | `dist_policy \w+` cắt tại `-` → `[\w-]+` | nhận `round-robin` |
| `start_proxy.py` | hardcode config → `--config` | test local |

### Vá B6 (timeout + test qua proxy)
- Proxy: connect timeout 3s, read timeout 30s (long-poll tối đa 25s).
- Diff proxy 127+/133- là thay hàm hỏng, không phải sửa nhỏ (khớp baseline).
- Peer gọi tracker TRỰC TIẾP, không qua proxy: tracker lấy IP từ TCP source; qua proxy sẽ thấy IP proxy.
- Hosts: `127.0.0.1 app1.local app2.local` (Linux/macOS `/etc/hosts`; Windows `C:\Windows\System32\drivers\etc\hosts` khi browser ngoài WSL).

## B7 — File transfer + progress bar

- R9 trọn với progress bar; file đi **TCP riêng**, không qua tracker.
- Chunk 64KB, cửa sổ 8, ACK từng chunk, sha256 cuối.
- Upload JSON base64 (tránh sửa framework đọc body nhị phân); cap **50 MiB** sau P1.5
  vì 100MB mất 193,36s (>120s), còn 50MB 3 lần đều 26,1–39,8s; vượt → `413`.
- Tên client chỉ là **basename** đã làm sạch/giới hạn 128 ký tự; lưu theo `transfer_id`,
  không bao giờ dùng tên client làm đường dẫn. `/download`, `/file-status` chỉ cho
  sender/receiver của transfer; người khác nhận `404`.
- `.part` → `db/files/<tid>_<name>`; sha256 lệch → failed + xóa `.part`; sender mất peer
  giữa chừng → `failed("peer_lost")` và đóng socket.
- Nhận xong ghi system message `[file] <name>` (`id=transfer_id`) để UI link `/download`.
- B7 không sửa `daemon/`; B8 chỉ vá **13 dòng** trong `daemon/httpadapter.py` cho timeout
  đọc request và BrokenPipe (xem mục B8).

## B8 — Chịu lỗi / phục hồi (rubric 7)

- **UDP presence:** tracker mở 1 thread UDP (mặc định 9001); peer gửi `hb` mỗi 5 s,
  `bye` khi logout, `discover`/`discover_reply` để tìm tracker. Datagram JSON ≤ 512 byte;
  `mac = HMAC-SHA256(hb_key, "user|seq|ts|t")`; tracker bỏ sai MAC, `seq` cũ,
  `|ts-now| > 30 s`, hoặc IP nguồn khác IP đã đăng ký.
- `hb_key` 32 byte ngẫu nhiên (hex) do tracker cấp trong `/submit-info`; **không** trả trong
  `/get-list` hay `discover_reply`, không log.
- `PEER_TTL = 15 s`; `bye` offline ngay. `POST /heartbeat` HTTP chỉ còn là fallback khi
  tracker/peer không cấu hình UDP hoặc tạo socket UDP lỗi.
- Discovery: unicast `127.0.0.1:<udp_port>` là đường kiểm thử chính; broadcast
  `255.255.255.255` là **best-effort**, test `skipTest` nếu môi trường chặn broadcast.
- **PING/PONG:** mỗi kết nối outgoing có reader + thread PING; PING/PONG là frame mã hóa,
  dùng cùng send-lock và cùng `SecureChannel` với file. `PING_INTERVAL=20 s`,
  `PING_TIMEOUT=30 s`; quá hạn → đóng kết nối và xóa khỏi bảng outgoing.
- **Reconnect:** mọi lần nối lại là handshake v2 mới (nonce mới, khóa phiên mới, counter 0);
  không tái dùng `SecureChannel` cũ. Handshake lỗi → xóa `K_AB` cache → lấy lại từ tracker
  **đúng một lần** → thử lại; vẫn lỗi → `502`.
- **master_secret đổi khi tracker restart; cache K_AB bị vô hiệu, xử lý bằng bước 2**
  (xóa cache, lấy khóa mới một lần, thử lại). Tracker restart cũng làm cookie cũ mất hiệu
  lực; peer cần đăng nhập lại trước khi lấy khóa.
- **`.part`:** dọn khi khởi động peer và khi kết nối nhận file đóng giữa chừng; file hoàn
  tất mới `os.replace` sang `db/files/`.
- B7 không sửa `daemon/`; B8 vá **13 dòng** trong `daemon/httpadapter.py` cho timeout
  request và BrokenPipe. Thêm `core/presence.py`, sửa `p2p/node.py`,
  `core/tracker_state.py`, `apps/tracker.py`, `start_tracker.py`, test/docs.
- **Kiểm thử B8:** `tests/test_resilience.py` — discover không lộ key; hb/bye; sai MAC,
  seq cũ, ts cũ, IP sai, datagram > 512 bị bỏ; TTL 15 s offline; PresenceClient hb/bye;
  PING thread qua kênh mã hóa; đóng socket giữa chừng → reconnect; file đang nhận bị ngắt
  qua kênh mã hóa → `.part` bị xóa; `.part` cũ bị dọn khi khởi động; tracker restart +
  master mới → cache khóa cũ → gửi lại thành công.

## B9 — Mã hóa payload P2P (rubric 8)

- **Phạm vi:** mọi frame sau `HELLO_ACK` (`FILE_*`, `PING`/`PONG`, `BYE`, `ERROR`, và
  `MSG` tương thích test cũ) đều được mã hóa. Luồng chat sản phẩm đi HTTP qua tracker nên
  không có E2EE. `HELLO`/`HELLO_ACK` là plaintext preface nhưng ACK có `proof` HMAC.
- **Khóa cặp stateless:** tracker giữ `master_secret` 32 byte **trong RAM**, sinh mới mỗi lần
  khởi động. `K_AB = HMAC-SHA256(master, "STRP-K|" + min(A,B) + "|" + max(A,B))`.
  `POST /session-key {"peer": X}` lấy danh tính từ **cookie**, không nhận `caller` từ body;
  peer lạ `404`, thiếu cookie `401`. Peer cache theo tên, xóa khi login/logout, không log/ghi đĩa.
- **Handshake v2:** `HELLO {v:2, username, nonce_A}`; `HELLO_ACK {v:2, username, nonce_B,
  proof}` với `prk = HMAC(K_AB, "STRP-S|"+nonce_A+nonce_B+"|"+A+"|"+B)` và
  `proof = HMAC(prk, "proof-B")`. `v != 2` bị từ chối; proof kiểm bằng `compare_digest`;
  frame mã hóa đầu tiên của A chứng minh A có khóa.
- **Khóa hướng:** `enc|ab`, `mac|ab`, `salt|ab`; hướng `ba` tương tự. A gửi `ab`, nhận `ba`;
  B ngược lại. Nonce = `salt4 || counter(8B BE)`, counter không truyền.
- **AEAD stdlib:** keystream `SHAKE-256(k_enc || nonce)`; ciphertext = plaintext XOR keystream;
  tag = `HMAC-SHA256(k_mac, aad || nonce || ciphertext)[:16]`, AAD = 5 byte header.
  Nhận: **kiểm tag trước**, chỉ tăng counter/giải mã khi tag đúng; sai → `bad_mac`, đóng.
- **Send-lock:** counter + mã hóa + `sendall` trong cùng lock; PING/file có thể gửi từ
  nhiều thread. Nhận mỗi kết nối chỉ 1 thread đọc.
- **Plaintext/replay/sửa gói/khóa sai:** đều đóng kết nối; thống kê `bad_mac`, `bad_frame`,
  `auth_fail` (không crash, không log bí mật). `HELLO`/`HELLO_ACK` sau `READY` → `bad_frame`.
- **PONG 0x18:** echo payload `PING`; thêm để test PING/PONG qua kênh mã hóa.
- **Không sửa `daemon/`: 0 dòng.** Chỉ thêm `p2p/secure.py`, sửa `p2p/node.py`,
  `p2p/frame.py`, `core/tracker_state.py`, `apps/tracker.py`, test/docs/script.

### Bảng đe dọa

| Đe dọa | Kết quả |
|---|---|
| Nghe lén trên dây P2P | **CHẶN** sau preface: chỉ thấy ciphertext + tag; `HELLO` lộ username/nonce. |
| Sửa gói / sửa header / tag | **CHẶN**: tag sai → đóng, `bad_mac`/`bad_frame`. |
| Replay / mất frame / đảo frame | **CHẶN**: counter kỳ vọng khác → tag sai → đóng. |
| Giả mạo peer không có `K_AB` | **CHẶN**: proof sai hoặc frame đầu tag sai → đóng, `auth_fail`/`bad_mac`. |
| Chat HTTP peer↔tracker | **GIỚI HẠN**: plaintext, tracker đọc nội dung để định tuyến; không E2EE. |
| Tracker biết `K_AB` (giữ master) | **GIỚI HẠN**: tracker là trusted; không chống tracker độc hại. |
| Không forward secrecy / không rekey | **GIỚI HẠN**: mất khóa dài hạn lộ phiên cũ; ngoài phạm vi B9. |
| Mật mã tự dựng, không chuẩn hóa | **GIỚI HẠN**: đây là AEAD giáo dục do ràng buộc chỉ stdlib; thực tế dùng AES-GCM/ChaCha20-Poly1305. |
| Log bí mật | **CHẶN**: không log khóa/nonce/plaintext; chỉ log username + loại lỗi. |

### Kiểm thử B9

- `tests/test_secure.py`: round-trip rỗng/1B/64KB/4MiB-17 + mọi type; lật bit mọi vị trí;
  replay/mất/đảo; sai khóa/hướng; nonce 10.000 frame; MITM relay (plaintext không lộ);
  tamper → đóng + carol không ảnh hưởng + gửi lại được; replay relay; forged peer/HELLO v1/
  plaintext sau ACK; proof sai → kết nối P2P bị từ chối; `/session-key` 401/404/cách ly;
  3×50 đồng thời + PING/PONG; file 5MB mã hóa sha256 khớp.
- Toàn bộ suite B1–B9 + B8 bổ sung: **127 test OK**, gồm B7 8MB không HoL.

## B10a — Chất lượng code + mô phỏng nhiều terminal

- Môi trường kiểm chứng: Python **3.12.3**, Linux WSL2 (kernel 6.18).
- Thêm route readiness `GET /ping` cho tracker/peer để simulation chờ bằng HTTP,
  không dùng sleep cố định.
- Sửa lỗi mẫu khi audit phát hiện: `__init__.py` dùng `apps.sampleapp`;
  `daemon/utils.py` dùng `urllib.parse`.
- Đóng `stdout` của sample server trong test để hết `ResourceWarning`.
- Style: `scripts/check_style.py` PASS trên 30 file được audit (dòng ≤79, docstring,
  không bare except, không print ngoài script, không TODO/FIXME).
- Audit: `scripts/audit_constraints.py` PASS; import ngoài stdlib chỉ còn
  `netifaces` của nhánh raw mẫu; đủ 7 route bắt buộc; không secret/db tracked.
- Simulation sau relay: N=10 PASS (24.610s), N=20 PASS (38.234s); đúng recipient,
  không trùng và tracker không ghi marker vào log;
  kill -9 offline trong 14.395s/13.562s (≤ TTL+5); cleanup sạch.
- Smoke: `tests/test_simulate_smoke.py` N=3 PASS.
- Full suite hiện tại: **149 test OK, 1 skip** trong 88.121s trên Windows.
- Clean-clone README check PASS: clone không có `db/`/`__pycache__`; seed user; tracker +
  2 peer + proxy `/ping`; login alice/bob; gửi và nhận tin qua urllib.
- Đồng bộ `docs/DESIGN.md` theo code thực tế: UI long-poll (không EventSource/SSE),
  P2P thread/connection (không selectors), API `/inbox` + `/ping`, upload JSON base64,
  `K_AB` HMAC-SHA256, AEAD SHAKE-256 + HMAC, bỏ `core/channel.py`/`core/message.py`
  và `p2p/engine.py` khỏi cây thư mục thực tế.

### B10b — Đối chiếu framework và test skip

`git diff --stat ab9bfcc -- daemon streaprous_socket start_backend.py` cho:
**6 file daemon, 208 insertions, 146 deletions**; `streaprous_socket/` và
`start_backend.py` không đổi (0 dòng).

| File:hàm | Trước → sau | Lý do |
|---|---|---|
| `daemon/backend.py:run_backend` | `raise ValueError` → `run_backend_standard(...)` | chạy localhost không cần root |
| `daemon/httpadapter.py:handle_client` | `recv(1024).decode()` → đọc loop theo `Content-Length` | body JSON/upload không bị cắt |
| `daemon/httpadapter.py:handle_client` | hook TODO → gọi `req.hook`, chạy coroutine | route ứng dụng chạy thật |
| `daemon/httpadapter.py:handle_client` | không có IP/query → chèn `x-client-ip`, `x-query` | chống giả IP, long-poll |
| `daemon/httpadapter.py:_hook_response` | chỉ 200 JSON → `(status, body, headers)` | 401/404/413/502 + Set-Cookie |
| `daemon/httpadapter.py:handle_client` | không timeout, BrokenPipe crash → timeout 5s + log | client treo/đóng không giữ thread |
| `daemon/request.py:extract_request_line` | exception trả 2 giá trị → 3 giá trị | `prepare` unpack đúng |
| `daemon/request.py:prepare` | `_raw_headers=None` → parse header/body/query | tránh `None.split`, có query |
| `daemon/response.py:build_content` | ghép `static/static/...` → bỏ tiền tố `static/` | phục vụ CSS/JS đúng |
| `daemon/response.py:build_response` | JS rơi 404 → nhánh `text/javascript` | UI tải được JS |
| `daemon/response.py:prepare_content_type` | JS rơi nhánh lỗi → thêm `javascript` | MIME JS |
| `daemon/proxy.py:forward_request` | `str`/404 khi lỗi → bytes/None/502, timeout 3s/30s | forward body, long-poll |
| `daemon/proxy.py:resolve_routing_policy` | biến `value` undefined/không counter → list + lock counter | round-robin thật |
| `daemon/proxy.py:handle_client` | `recv(1024)`, thiếu Host NameError → đọc đủ body, 400/404/413/502 | proxy chạy thật |
| `daemon/proxy.py:run_proxy` | accept loop TODO → thread/connection | nhiều client đồng thời |
| `daemon/utils.py:get_auth_from_url` | `from urlparse` (Python 2) → `urllib.parse` | import lỗi thời, audit B10a |

- Test skip duy nhất: `tests/test_resilience.py:PresenceUnitTest.test_broadcast_discovery_best_effort`.
  Lý do: môi trường WSL/container không quan sát được reply broadcast; unicast vẫn test PASS,
  broadcast là best-effort và đã ghi ở mục B8.
- PDF tool: máy không có `pandoc`/`libreoffice`/`wkhtmltopdf`; tạo `docs/report.html` tự chứa
  CSS, không CDN/JS; xuất PDF bằng browser Ctrl+P.
- Gói nộp: `dist/CO3094_streaprous_submission.zip`, **70 file, khoảng 198 KB**; đã giải nén
  chạy `check_style` PASS, `audit_constraints` PASS, **145 test OK (1 skip)**, simulate N=3 PASS
  (15.834s).
- B3 ENOSPC: code hiện bắt `OSError` trong `_handle_incoming`, gửi `ERROR`, xóa `.part`;
  test mới `tests/test_file_transfer.py:test_disk_full_fails_both_and_cleans_part` PASS,
  không phải sửa code ứng dụng.
- Benchmark P1.5: `docs/bench/results.csv`; 3 lần/loại, txt 0.053s, jpg 0.054s, zip 0.117s,
  pdf 0.234s, mp3 0.626s, bin 3.848s, bin50 30.729s (median); chat rảnh p50/p95/max
  0.0038/0.0057/0.0416s; đang gửi 20MB 0.0281/0.0425/0.0508s. Chat không bị chặn nhưng
  p50 tăng 1,9 -> 14,5 ms (~7,6 lần). 100MB (timeout 600s):
  upload 184.022s, P2P 9.338s, total 193.360s, peak 433.3 MiB; vì >120s nên hạ MAX_FILE
  xuống 50 MiB. Hash nguồn/nhận khớp mọi case.
- `check_doc_refs.py`: **523 refs, 0 errors** sau khi quét cả `.tex`; 5 FAIL ban đầu là `/whoami-basic`, `/inbox`,
  `../../x`, `a/b`, `C:\x`; đã lọc route `/...`, traversal `..`, đường dẫn ổ đĩa, example `a/b`;
  quy tắc không loại bỏ path:hàm thật. 6 sơ đồ PlantUML tạo nhưng **chưa render**
  (máy không có plantuml/java). Full suite: **145 test OK, 1 skip, 0 ResourceWarning**.
- Việc A xác nhận: UDP mặc định 9001 (`core/presence.py:DEFAULT_UDP_PORT`, `start_tracker.py`);
  README demo dùng **9100 như tham số ví dụ** (mặc định 9001), simulate dùng cổng động.
  Không còn ngày `[cần xác nhận]`.
  PONG sửa theo code: PING rỗng, PONG echo payload PING nên cũng rỗng. Tên file thật:
  `D1_architecture.puml`, `D2_seq_init.puml`, `D3_seq_message.puml`,
  `D4_seq_file.puml`, `D5_state_file.puml`, `D6_flow_file.puml`.

### B10b — PHA 2 LaTeX

- `docs/latex/preamble.tex` chép theo preamble người dùng; `main.tex` đổi duy nhất
  `\fancyfoot[L]` sang **BTL Mạng máy tính (CO3094)**.
- Thêm `fontspec` có điều kiện `\ifdefined\XeTeXversion` + DejaVu Serif để Tectonic/XeTeX
  hiển thị tiếng Việt; pdfLaTeX không nạp package này. Thêm `\setlength{\emergencystretch}{3em}`
  để giảm overfull.
- Biên dịch bằng `tectonic` (XeTeX) thành `docs/latex/main.pdf`: **23 trang** sau khi chèn
  6 ảnh PlantUML, 0 missing character; chưa có `pdflatex`/`latexmk` trong máy.
- Ảnh D1--D6 đang là placeholder `\IfFileExists`; người dùng render `.puml` vào
  `docs/latex/figs/` rồi biên dịch lại. `figs/hcmut.png` đã copy từ `docs/hcmut.png`.
- `check_doc_refs.py` quét cả `.tex`: **523 refs, 0 errors**.
