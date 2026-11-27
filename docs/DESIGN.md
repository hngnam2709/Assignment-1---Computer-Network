# DESIGN — Thiết kế kiến trúc (Giai đoạn 1, bản duyệt v3 — TCP)

> Tài liệu thiết kế cho đề CO3094 (HTTP server + chat relay), chấm theo thang 10 bước của
> Assignment 1.
>
> **Thay đổi lớn ở v3:** bỏ hoàn toàn lớp tin cậy tự viết trên UDP; P2P chạy trên **TCP**
> (bám sát tinh thần `streaprous_socket`). Lý do: TCP đã lo truyền tin cậy, đúng thứ tự,
> kiểm lỗi, điều khiển luồng/tắc nghẽn. Ứng dụng chỉ cần thêm **framing, chunking, toàn vẹn
> sha256**.
>
> Phần UDP cũ được lưu ở `docs/archive/udp-reliable/` để đối chiếu, **không dùng nữa**.

---

## 1.1 Kiến trúc tổng thể

```mermaid
flowchart LR
    subgraph Client["Trình duyệt (JS client-side only)"]
        UI["HTML/CSS/JS<br/>fetch / long-poll"]
    end

    subgraph Proxy["Proxy (start_proxy.py)"]
        P["Định tuyến theo Host<br/>round-robin (backend stateless)"]
    end

    subgraph Tracker["Tracker (start_tracker.py) — 1 bản duy nhất"]
        T["Đăng ký peer · Auth<br/>relay queue + channel<br/>dẫn xuất file session key"]
    end

    subgraph PeerA["Peer daemon A (StreapRous)"]
        PA_UI["HTTP: UI + REST (thread)"]
        PA_P2P["P2P engine (TCP + thread/connection)"]
    end

    subgraph PeerB["Peer daemon B (StreapRous)"]
        PB_UI["HTTP: UI + REST (thread)"]
        PB_P2P["P2P engine (TCP + thread/connection)"]
    end

    UI -- "HTTP (fetch/long-poll)" --> PA_UI
    UI -- "HTTP" --> PB_UI
    PA_UI -- "HTTP chat relay" --> T
    PB_UI -- "long-poll relay" --> T
    PA_P2P <-- "TCP file + frame (AEAD)" --> PB_P2P
```

### Ba lớp tách bạch (yêu cầu của rubric)

| Lớp | Thành phần | Nhiệm vụ | Thư mục |
|---|---|---|---|
| **Network** | socket TCP chuẩn, thread/connection, framing | nhận/gửi byte, framing | `daemon/`, `p2p/` |
| **Logic / data** | auth, tracker state, channel, file transfer, message | xử lý nghiệp vụ, không biết socket | `core/`, `apps/` |
| **UI** | HTML/CSS/JS (client-only) | hiển thị, nhập liệu, progress | `www/`, `static/` |

Nguyên tắc: handler trong `apps/` **không** thao tác socket; nó chỉ gọi hàm trong `core/`.
Mọi giao tiếp socket P2P nằm trong `p2p/`; UI chỉ nói chuyện với backend qua `fetch` và long-poll.

### Ánh xạ rubric 10 bước (đã gán lại)

| Rubric | Nội dung | Làm ở |
|---:|---|---|
| 1 | Thiết kế giao thức (frame, message type) | B1 |
| 2 | Handshake (client ↔ server, nhận ACK) | B2 |
| 3 | Xác thực + trạng thái | B3 |
| 4 | Đồng thời (thread/connection) | B4 |
| 5 | **Broadcast / unicast / định tuyến tin nhắn** | **B4** |
| 6 | Truyền file tin cậy | B7 |
| 7 | Chịu lỗi / phục hồi | B8 |
| 8 | Bảo mật | B9 |
| 9 | UI HTTP (JS client-only) | B5 |
| 10 | Kiểm thử / chất lượng | B10 |

> **Proxy** là yêu cầu của môn CO3094 (định tuyến theo `Host`, round-robin) nhưng **không tính
> một bước rubric riêng** — làm ở B6.

### Hai kênh dữ liệu

1. **Kênh điều khiển (control plane) — HTTP qua StreapRous (TCP).**
   - Trình duyệt ↔ peer daemon: REST + tải UI + upload file.
   - Peer daemon ↔ tracker: đăng ký, relay/long-poll chat, lấy danh sách và session key file.
   - Proxy ở giữa: định tuyến theo `Host` + round-robin — **chỉ cho backend stateless**.

2. **Kênh dữ liệu file — P2P qua TCP + frame tự định nghĩa.**
   - Peer ↔ peer: chunk file, ACK và kiểm SHA-256; frame được bảo vệ bằng AEAD hiện có.
   - Chat không dùng kết nối này: tracker nhận plaintext, định tuyến direct/all/channel và
     peer nhận long-poll. Mỗi file mở một kết nối TCP riêng nên không chặn chat relay.

---

## 1.2 Vai trò từng tiến trình

### Proxy (`start_proxy.py`)
- Đọc `config/proxy.conf` → bảng `host -> [backend...] + policy`.
- Nhận HTTP request, đọc header `Host`, chọn backend (round-robin nếu nhiều backend).
- Chuyển tiếp request/response, hỗ trợ `proxy_set_header`.
- **Stateful vs stateless**: tracker giữ bảng peer → chỉ chạy **1 bản**, không đặt sau
  round-robin. Round-robin chỉ demo trên backend stateless (trang tĩnh).

### Tracker (`start_tracker.py` — một StreapRous webapp)
- Bảng peer: `{username: {ip, http_port, p2p_port, status, last_seen}}`.
- Bảng kênh: `{channel: {members: set}}`.
- Hàng đợi relay có giới hạn theo user; nội dung chỉ ở RAM, không ghi log/đĩa.
- Xác thực peer, cấp **session cookie** (RFC 6265) và **dẫn xuất session key P2P** bằng
  HMAC-SHA256 từ `master_secret`.
- API thêm `/relay` và `/relay-inbox`; sender luôn lấy từ session cookie.

### Peer daemon (`start_peer.py` — StreapRous webapp + P2P engine)
- Phục vụ UI tĩnh (`www/`, `static/`).
- REST cho trình duyệt: `/login`, `/logout`, `/connect-peer`, `/send-peer`,
  `/broadcast-peer`, `/upload`, `/download`, `/file-status`, `/channels`, `/whoami`,
  `/peers`, `/inbox` (long-poll), `/ping`.
- **P2P engine**: TCP blocking + thread-per-connection cho file; chat nhận bằng một thread
  long-poll tracker. Xem 1.7.

---

## 1.3 Bảng API REST

Quy ước: route **hỗ trợ cả có/không slash đuôi**; body/response JSON UTF-8.
**Hai tầng xác thực**:
- **Tầng 1 (trình duyệt ↔ peer):** cookie session (RFC 6265).
- **Tầng 2 (peer ↔ tracker):** session riêng của peer với tracker.

Tài khoản lấy từ `db/users.json` (mật khẩu băm + salt).

### API của tracker (peer ↔ tracker)

| Method | Path | Request | Response (200) | Lỗi |
|---|---|---|---|---|
| POST | `/login` | `{username, password}` | `Set-Cookie` + `{ok, username}` | 401 |
| POST | `/submit-info` | `{http_port, p2p_port}` | `{ok, ip, hb_key, udp_port}` | 401, 400 |
| GET | `/get-list` | — | `{peers: [...]}` | 401 |
| POST | `/session-key` | `{peer}` | `{key}` | 401, 404 |
| GET | `/get-channels` | — | `{channels: [...]}` | 401 |
| POST | `/add-list` | `{type: "channel", name}` | `{ok, members}` | 401, 400 |
| POST | `/relay` | `{target?, channel?, text}` | `{msg_id, ts, delivered}` | 400, 401, 403, 404 |
| GET | `/relay-inbox?since=&wait=` | — | `{messages, last_seq}` | 400, 401 |
| POST | `/heartbeat` | — | `{ok: true}` | 401 |
| POST | `/logout` | — | `{ok: true}` | 401 |
| GET | `/whoami-basic` | — | `{username}` | 401 |
| GET | `/ping` | — | `{ok: true}` | — |

> `/submit-info` nhận cả `http_port` và `p2p_port`; IP lấy từ địa chỉ nguồn.
> Tracker giữ queue chat giới hạn trong RAM để relay; không ghi nội dung vào log hay đĩa.

### API của peer (trình duyệt ↔ peer)

| Method | Path | Request | Response (200) | Lỗi |
|---|---|---|---|---|
| POST | `/login` | `{username, password}` | `Set-Cookie` + `{ok}` | 401 |
| POST | `/logout` | — | `{ok: true}` | 401 |
| POST | `/connect-peer` | `{target}` | `{ok, target}` | 401, 404, 502 |
| POST | `/send-peer` | `{target, text}` | `{ok, msg_id, ts}` | 401, 404, 502 |
| POST | `/broadcast-peer` | `{channel?, text}` | `{ok, delivered, failed}` | 401, 404 |
| GET | `/whoami`, `/peers`, `/channels` | — | JSON tương ứng | 401 |
| POST | `/channels` | `{name}` | `{ok, members}` | 401, 400 |
| POST | `/upload` | JSON `{target, filename, size, data_b64}` | `{transfer_id}` | 401, 404, 413 |
| GET | `/file-status?id=` | — | `{state, progress_pct, ...}` | 401, 404 |
| GET | `/download?id=` | — | bytes file | 401, 404 |
| GET | `/inbox?since=&wait=` | — | `{messages, last_seq}` | 401, 400 |
| GET | `/ping` | — | `{ok: true}` | — |

**Đường đi của file:**
- Browser đọc file bằng File API, base64 hóa rồi `POST /upload` lên peer cục bộ.
- Peer nhận JSON, mở **kết nối TCP riêng** tới `p2p_port` đích, gửi `FILE_META` + chunk 64KB.
- Peer đích ghi `.part`, kiểm sha256, đổi tên; browser poll `/file-status` rồi `/download`.

**Signaling file:** tracker không push khóa. `K_AB = HMAC-SHA256(master, "STRP-K|" +
sorted(A,B))`; A lấy qua `/session-key`, B lấy khi nhận `HELLO` của kết nối file.

---

## 1.4 Giao thức P2P trên TCP

### 1.4.1 Framing — `[4B length][1B type][payload]`

TCP là **dòng byte**, không có ranh giới thông điệp → phải tự đóng gói (giống cách
`streaprous_socket` đọc độ dài trước khi đọc thân).

```
+----------------+-----------+---------------------------+
| length (4B BE) | type (1B) | payload (length - 1 byte) |
+----------------+-----------+---------------------------+
```

- `length` = số byte **sau** trường length = `1 + len(payload)`.
- Giới hạn an toàn: `MAX_FRAME = 4 MiB` cho frame điều khiển/chat; chunk file 64KB nằm dưới mức này.
- Đọc: `recv_exact(4)` → `n`; nếu `n - 1 > MAX_FRAME` → đóng kết nối; `recv_exact(n)` → `type` + `payload`.
- **Không cần magic/version/seq/ack/checksum**: TCP đã đảm bảo; phiên bản giao thức khai báo
  trong `HELLO`.

**Chọn socket cho kênh P2P (kiểm tra ở B2).** Mặc định dùng **socket TCP chuẩn**
(`socket.socket(AF_INET, SOCK_STREAM)`) vì cần gửi/nhận frame nhị phân tùy ý và kiểm soát
buffer đọc/ghi. Ở B2 sẽ kiểm tra `streaprous_socket` (raw TCP) có cho phép đọc/ghi frame nhị
phân tùy ý hay không: nếu có, có thể dùng lại; nếu bị ràng buộc bởi HTTP dispatcher/handshake
riêng thì **chốt dùng socket chuẩn** và ghi lý do vào báo cáo (mục Challenges).

**Quy tắc an toàn khi đọc frame.** Nếu `length > MAX_FRAME` (hoặc `length < 1`) →
**đóng kết nối ngay, trước khi đọc payload và trước khi cấp phát bộ đệm**. Không bao giờ tin
`length` do peer gửi để cấp phát bộ nhớ; đây là chống DoS và có test riêng ở B1.

### 1.4.2 Bảng message type

| Hex | Tên | Hướng | Payload |
|---:|---|---|---|
| `0x01` | `HELLO` | mở kết nối → server | JSON `{v:2, username, nonce}` |
| `0x02` | `HELLO_ACK` | server → mở kết nối | JSON `{v:2, username, nonce, proof}` |
| `0x10` | `MSG` | hai chiều | JSON `{id, sender, to, channel, text, ts}` |
| `0x11` | `FILE_META` | gửi → nhận | JSON `{transfer_id, filename, size, sha256, chunk_size, chunks}` |
| `0x12` | `FILE_CHUNK` | gửi → nhận | `[4B chunk_index][bytes]` |
| `0x13` | `FILE_ACK` | nhận → gửi | JSON `{transfer_id, next_chunk, ok}` |
| `0x14` | `FILE_DONE` | gửi → nhận | JSON `{transfer_id}` |
| `0x15` | `PING` | hai chiều | rỗng |
| `0x16` | `BYE` | hai chiều | rỗng |
| `0x17` | `ERROR` | hai chiều | JSON `{code}` |
| `0x18` | `PONG` | hai chiều | echo payload `PING` |

> `HELLO`/`HELLO_ACK` là **preface** ngắn (2 frame), không phải handshake 4 bước kiểu UDP cũ.
> Nhiệm vụ: xác thực hai chiều bằng `K_AB`, trao đổi `nonce` để sinh khóa **riêng cho kết nối**.

### 1.4.3 Truyền file

- **Chunk 64KB** (`CHUNK_SIZE = 65536`), `chunks = ceil(size / chunk_size)`.
- `FILE_META` mang **sha256 của toàn file** để kiểm cuối.
- `FILE_CHUNK` = `[4B chunk_index][≤64KB dữ liệu]`; gửi tuần tự trên **kết nối riêng**.
- `FILE_ACK` cập nhật tiến độ + backpressure (TCP đã lo flow control, ACK chủ yếu cho UI).
- `FILE_DONE` kết thúc; bên nhận kiểm sha256:
  - khớp → `FILE_ACK {ok:true}`;
  - lệch → xóa `.part`, `ERROR {code: 0x06}`, yêu cầu gửi lại.
- Vì mỗi file một kết nối và chat dùng HTTP relay, file **không chặn** luồng chat.

> **Ghi chú bắt buộc trong báo cáo:** *"reliability do TCP đảm nhiệm; ứng dụng bổ sung framing,
> chunking, toàn vẹn sha256."*

### 1.4.4 Mã hóa từng frame (mức ứng dụng)

- Frame sau khi mã hóa: `[4B length][1B type][ciphertext][tag 16B]`,
  `length = 1 + len(ciphertext) + 16`.
- **AAD** = 5 byte đầu frame `[4B length][1B type]` → sửa type/length sẽ vỡ tag.
- **Khóa riêng mỗi hướng, mỗi kết nối** (xem 1.6).
- **Nonce** = `salt(4B) ‖ counter(8B)`, counter tăng 1 mỗi frame trên hướng đó.
  Không truyền nonce; hai bên tự dựng.
- Vì TCP **không retransmit ở tầng ứng dụng** (nó tự gửi lại đúng các byte cũ), không có
  chuyện mã hóa lại cùng nonce ⇒ **không tái sử dụng nonce**.
- Chống replay: bên nhận giữ `last_counter`; frame có counter ≤ last bị bỏ.

### 1.4.5 Vì sao không bọc `ssl` lên `streaprous_socket`

1. `streaprous_socket` đã có **handshake raw + packet dispatcher** riêng; chèn TLS vào giữa
   buộc phải sửa lõi framework — trái nguyên tắc "sửa tối thiểu".
2. TLS cần **chứng chỉ** + tin cậy CA; với demo nội bộ phải tự ký và cấu hình trình duyệt.
3. Mô hình tin cậy ở đây là **tracker giới thiệu + K_AB chia sẻ**, không cần PKI công khai.
   AEAD từng frame cho confidentiality + integrity đúng nhu cầu, lại **dễ chứng minh/test**.
4. Rubric B8 muốn thấy **ta tự cài bảo mật**, không phải bật một cờ TLS.

---

## 1.5 State diagram

### Trạng thái peer

```
OFFLINE --submit-info--> REGISTERED --connect-peer--> CONNECTED
   ^                                                    |
   +-------------------- BYE / timeout / kill ----------+
```

### Trạng thái một kết nối TCP P2P

```
CONNECTING --TCP connected--> HELLO_SENT --HELLO_ACK hợp lệ--> ESTABLISHED
     |                              |                              |
     +--- TCP error ---------------+--- timeout/ERROR ------------+
                                                                    |
                              ESTABLISHED --BYE / lỗi mạng--> CLOSED
```

- Chat: không có kết nối P2P; peer long-poll queue tracker.
- Kết nối file: mở mới cho mỗi lần gửi, đóng sau `FILE_DONE`/`FILE_ACK`.

### Trạng thái truyền file

```
Gửi:   IDLE --upload--> SENDING --FILE_DONE--> WAIT_ACK --ok--> DONE
                        |                         |
                        +--(lỗi mạng/hủy)-------->+--(sha256 lệch)--> FAILED

Nhận:  IDLE --FILE_META--> RECEIVING --đủ chunk--> VERIFYING --sha256 khớp--> DONE
                                  |                     |
                                  +--(BYE/lỗi)---------->+--(lệch)--> FAILED
```

Lưu file: `db/incoming/<transfer_id>.part`; kiểm sha256 xong mới đổi tên vào `db/files/`.

---

## 1.6 Mô hình bảo mật

### Hai tầng xác thực

| Tầng | Ai ↔ ai | Cơ chế | Mục đích |
|---|---|---|---|
| 1 | Trình duyệt ↔ peer daemon | Cookie session (RFC 6265) | Xác thực người dùng |
| 2 | Peer daemon ↔ tracker | Session riêng (token/session_id) | Xác thực peer, nhận khóa |

Tài khoản: `db/users.json` (username + mật khẩu băm `pbkdf2_hmac`/`scrypt` + salt).

### Ai tin ai

- **Tracker** là trust anchor: giữ `master secret`, dẫn xuất khóa phiên cho mọi cặp peer.
- **Peer tin tracker** qua kênh điều khiển (session tầng 2).
- **A tin B** qua `K_AB` do tracker dẫn xuất (không cần tin nhau từ trước).

### Cách B lấy K_AB

1. A gọi `POST /connect-peer` trên peer A; peer A lấy `K_AB` qua tracker `/session-key`.
2. A mở TCP tới `ip:p2p_port` của B, gửi `HELLO {v:2, username, nonce_A}`.
3. B gọi `/session-key` để lấy cùng `K_AB`, kiểm proof trong `HELLO_ACK`.
4. Sau ACK, mọi frame đều được mã hóa; frame đầu của A chứng minh A có khóa.

Tracker **không push, không lưu** `K_AB`; hai bên tự tính lại từ `master_secret` + tên cặp.

### Dẫn xuất khóa

```
K_AB     = HMAC-SHA256(master_secret, "STRP-K|" + min(A,B) + "|" + max(A,B))
prk      = HMAC-SHA256(K_AB, "STRP-S|" + nonce_A + nonce_B + "|" + A + "|" + B)
proof    = HMAC-SHA256(prk, "proof-B")
enc|ab   = HMAC-SHA256(prk, "enc|ab")
mac|ab   = HMAC-SHA256(prk, "mac|ab")
salt|ab  = HMAC-SHA256(prk, "salt|ab")[:4]
```

- `nonce_A`, `nonce_B`: 16 byte ngẫu nhiên, sinh **mới mỗi kết nối**, trao đổi trong
  `HELLO`/`HELLO_ACK`.
- Khóa mã hóa, khóa MAC, salt **tách riêng theo hướng** và đổi mỗi kết nối.
- Chỉ dùng `hmac` + `hashlib.sha256` của stdlib.

### AEAD mỗi frame (thuần stdlib)

Vì đề cấm thư viện ngoài và stdlib **không có AES**, dùng **encrypt-then-MAC**:

1. `nonce = salt(4B) ‖ counter(8B BE)`; `keystream = SHAKE-256(k_enc ‖ nonce).digest(n)`.
2. `ciphertext = plaintext XOR keystream`; tag = `HMAC-SHA256(k_mac, aad ‖ nonce ‖ ciphertext)[:16]`,
   AAD = 5 byte header `[length][type]`.
3. Nhận: kiểm tag trước bằng `hmac.compare_digest`; chỉ tăng counter/giải mã khi tag đúng.

> Đây là mô hình giáo dục do ràng buộc chỉ dùng stdlib; không phải chuẩn công nghiệp như
> AES-GCM/ChaCha20-Poly1305. Giới hạn được ghi trong báo cáo.

### Mối đe dọa

| Đe dọa | Chặn bằng |
|---|---|
| Nghe lén file P2P | AEAD từng frame (confidentiality) |
| Giả mạo/sửa frame (kể cả type/length) | tag AEAD với AAD = frame header |
| Phát lại frame cũ | counter tăng đơn điệu + `last_counter` |
| Đoán mật khẩu | băm + salt |

| Giới hạn (công khai) | Giải thích |
|---|---|
| Chat relay HTTP plaintext | tracker thấy nội dung để định tuyến; chưa có TLS/E2EE |
| Tracker biết master → biết mọi K_AB | giả định thiết kế (tracker là trust anchor) |

---

## 1.7 Mô hình đồng thời

**P2P engine: TCP blocking + thread-per-connection** (đáp ứng đồng thời thực tế):

- Một listener thread `accept()` kết nối file; mỗi incoming có một handler thread.
- Mỗi outgoing `PeerConnection` có reader thread và PING thread; send-lock bảo vệ
  encrypt + `sendall`.
- File dùng kết nối TCP riêng và thread gửi riêng; chat dùng long-poll tracker độc lập.
- Timeout/heartbeat dùng `threading.Event` + `socket.settimeout`, không dùng selectors.
- `.part` được dọn lúc khởi động và khi kết nối nhận đóng giữa chừng.

**HTTP vẫn thread-per-connection** (thiết kế gốc StreapRous). Peer HTTP gọi trực tiếp
`PeerNode`; các bảng chia sẻ được bảo vệ bằng `threading.Lock`/`Condition`.

| Thành phần | Cơ chế | Dữ liệu chia sẻ | Bảo vệ |
|---|---|---|---|
| Tracker HTTP | thread/connection | `peer_table`, `channels`, `sessions` | `threading.Lock` |
| Peer HTTP | thread/connection | `history`, `transfers`, `outgoing` | `threading.Lock`/`Condition` |
| Peer P2P | listener + thread/connection | kết nối TCP, buffer | send-lock từng kết nối |
| Presence | UDP thread | `last_seen`, `seq` | `threading.Lock` |

Quy tắc: **không gọi hàm mạng khi đang giữ lock**; thứ tự khóa cố định.

---

## 1.8 Cấu trúc thư mục cuối cùng

```
CO3094_streaprous/
├── daemon/                  # framework gốc — SỬA TỐI THIỂU
│   │                        #   (nối run_backend_standard, gọi hook, parse body theo
│   │                        #    Content-Length, css/images đúng đường dẫn)
├── streaprous_socket/       # raw TCP — giữ nguyên (đụng khi tới B2)
├── apps/
│   ├── tracker.py           # NEW — webapp tracker
│   └── peer.py              # NEW — webapp peer (chat/file/UI REST)
├── core/                    # NEW — logic không biết socket
│   ├── auth.py              # băm mật khẩu, session store
│   ├── tracker_state.py     # peer table, channel, hb_key (thread-safe)
│   ├── presence.py           # UDP heartbeat + discovery
│   └── file_transfer.py     # chunking 64KB, progress, sha256
├── p2p/                     # NEW — P2P over TCP
│   ├── frame.py             # pack/unpack [4B len][1B type]
│   ├── node.py              # PeerNode, PeerConnection, handshake
│   └── secure.py            # AEAD từng frame (stdlib)
├── www/                     # UI HTML
├── static/css/, static/js/  # UI assets (JS client-only)
├── config/proxy.conf        # cấu hình proxy
├── db/users.json            # tài khoản đã băm
├── start_tracker.py         # NEW
├── start_peer.py            # NEW
├── tests/                   # NEW — unit + integration
├── docs/                    # DESIGN, PROTOCOL, DECISIONS
│   └── archive/udp-reliable/  # thiết kế UDP cũ (không dùng)
├── requirements.txt         # không có dependency mới
└── README.md                # hướng dẫn từng bước
```

---

## 1.9 Kế hoạch kiểm thử

### Unit test (stdlib `unittest`)

| Mục | Nội dung |
|---|---|
| `p2p/frame.py` | pack/unpack round-trip; length sai/âm/quá lớn bị loại; type lạ bị loại |
| `p2p/secure.py` | mã hóa/giải mã; sửa 1 byte AAD → tag fail; sửa payload → fail; replay counter bị chặn |
| `p2p/secure.py` | hai bên suy ra cùng khóa; khóa hai hướng khác nhau; `k_enc ≠ k_mac`; mỗi kết nối khóa khác nhau |
| `core/auth.py` | băm khớp, sai mật khẩu từ chối |
| `core/tracker_state.py` | thêm/xóa peer; 2 thread cùng ghi |
| `core/file_transfer.py` | chunk 64KB; sha256 khớp/lệch; dọn `.part` |

### Test tích hợp

- 3 peer thật: broadcast + unicast; chứng minh **unicast không qua tracker**.
- Truyền file 1B/64KB/64KB+1/2MB/5MB/8MB: **sha256 khớp**, progress đúng.
- **Chat vẫn chạy khi đang gửi file lớn** (nhờ kết nối riêng).
- Ngắt kết nối giữa chừng → reconnect; `.part` được dọn.

### Kịch bản demo (B10)

- 2 trình duyệt (2 peer, hostname `app1.local`/`app2.local` để cookie không đè) + tab ẩn danh;
  progress bar chạy thật; notification tin mới.

---

## 1.10 Ràng buộc thư viện

**Chỉ dùng thư viện chuẩn Python + gói đã có trong sample code** (`netifaces`). Không thêm gì khác.

- **Runtime**: `socket`, `threading`, `struct`, `hashlib`, `hmac`, `secrets`, `json`,
  `urllib`, `logging`, `unittest`, ... + `netifaces` chỉ cho nhánh raw mẫu.
- **Mã hóa**: AEAD tự xây từ `hmac` + `hashlib.sha256` (stdlib) — xem 1.4.4/1.6.
- **Test**: `unittest` (stdlib).
- **Format**: PEP 8 / PEP 257.

---

## 1.11 Lộ trình

Xem `docs/ROADMAP.md` — 10 bước ưu tiên **đường chạy được sớm**:
login cookie → tracker relay → UI → proxy → file P2P → resilience → mã hóa → test/báo cáo.

---

**KẾT THÚC GIAI ĐOẠN 1 (v3 — TCP).** Chờ duyệt trước khi code.
