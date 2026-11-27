# PROTOCOL — Chat relay HTTP và truyền tệp P2P trên TCP

> Nguồn chân lý cho định dạng frame giữa hai peer. Mọi số nguyên nhiều byte dùng
> **network byte order (big-endian)**.
>
> **Bản v2 (TCP):** thay hoàn toàn đặc tả UDP cũ. TCP đảm nhiệm truyền tin cậy, đúng thứ tự,
> kiểm lỗi, điều khiển luồng; ứng dụng chỉ thêm **framing, chunking, toàn vẹn sha256**.

---

## 1. Phân tầng

| Tầng | Giao thức | Vai trò |
|---|---|---|
| Ứng dụng | HTTP/1.1 (StreapRous) | Tracker, UI, REST, upload/download |
| Vận chuyển | **TCP** | Tin cậy, đúng thứ tự, flow/congestion control |
| Chat relay | HTTP JSON | Tracker định tuyến, peer nhận bằng long-poll |
| Phiên P2P | **Frame tự định nghĩa** (tài liệu này) | Truyền tệp, keepalive, mã hóa từng frame |

---

## 2. Framing

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-------------------------------+-----------+
|          length (u32 BE)      | type (u8) |  payload ...
+-------------------------------+-----------+
```

- `length` = số byte **sau** trường length = `1 + len(payload)`.
- `type` = loại frame (mục 3).
- Đọc phía nhận:

```
n = recv_exact(4)                  # u32 BE
if n < 1:                          # frame rỗng không hợp lệ
    đóng kết nối
if n - 1 > MAX_FRAME:              # QUÁ LỚN
    đóng kết nối NGAY              # không đọc / không cấp phát payload
body = recv_exact(n)               # chỉ đọc khi length hợp lệ
type, payload = body[0], body[1:]
```

- **Quy tắc an toàn:** nếu `length > MAX_FRAME` (hoặc `length < 1`) → **đóng kết nối trước khi
  đọc payload và trước khi cấp phát bộ đệm**. Không bao giờ tin `length` của peer để cấp phát.
  Có test riêng cho trường hợp này.

- `MAX_FRAME = 4 * 1024 * 1024` (4 MiB) cho frame thường; `FILE_CHUNK` tối đa
  `1 + 4 + 65536` byte.
- **Không có** magic/version/seq/ack/checksum: TCP đã lo; phiên bản khai báo trong `HELLO`.

---

## 3. Loại frame

| Hex | Tên | Hướng | Payload |
|---:|---|---|---|
| `0x01` | `HELLO` | client → server | JSON `{v:2, username:A, nonce:32 hex}` |
| `0x02` | `HELLO_ACK` | server → client | JSON `{v:2, username:B, nonce:32 hex, proof:64 hex}` |
| `0x10` | `MSG` | tương thích test cũ | Không dùng trong luồng chat của UI |
| `0x11` | `FILE_META` | gửi → nhận | JSON `{transfer_id, filename, size, sha256, chunk_size, chunks}` |
| `0x12` | `FILE_CHUNK` | gửi → nhận | nhị phân `[4B chunk_index][bytes]` |
| `0x13` | `FILE_ACK` | nhận → gửi | JSON `{transfer_id, next_chunk, received, ok}` |
| `0x14` | `FILE_DONE` | gửi → nhận | JSON `{transfer_id}` |
| `0x15` | `PING` | hai chiều | payload tùy ý; reply `PONG` |
| `0x16` | `BYE` | hai chiều | JSON `{reason}` |
| `0x17` | `ERROR` | hai chiều | JSON `{code}` (vd `unknown_peer`) |
| `0x18` | `PONG` | hai chiều | echo payload của `PING` |

- `HELLO`/`HELLO_ACK` là **preface plaintext** nhưng `HELLO_ACK` có `proof` xác thực
  responder; mọi frame **sau** `HELLO_ACK` đều được mã hóa (mục 6).
- `v` khác `2` bị từ chối (`bad_version`), chống hạ cấp về giao thức cũ.
- Chat sản phẩm không gửi `MSG` P2P; tracker tạo `id`, gắn `sender` từ cookie đã xác thực
  và đưa cùng một bản tin vào đúng một hàng đợi của mỗi người nhận.
- **Decoder hỏng thì đóng kết nối:** khi gặp `length < 1`, `length > MAX_FRAME` hoặc type lạ,
  decoder chuyển sang trạng thái hỏng; mọi lần `feed` sau đều ném lỗi và tầng trên **đóng kết
  nối** (không bỏ qua rồi đọc tiếp, vì ranh giới frame đã mất).

### 3.1 Payload JSON

- UTF-8, không BOM; key ngắn gọn.
- Trường lạ **bỏ qua**; thiếu trường bắt buộc → `ERROR {code}`.

---

## 4. Vòng đời một kết nối

### 4.0 Trạng thái kết nối

```
CONNECTING --(TCP connect)--> HELLO --(HELLO_ACK hợp lệ)--> READY
    |                            |                            |
    +--(TCP lỗi)-----------------+--(timeout/ERROR)----------+
                                                              |
                              READY --(BYE)--> CLOSING --(đóng socket)--> CLOSED
```

- `HELLO` = đang trao đổi preface xác thực (2 frame).
- `READY` = đã xác thực, có khóa phiên; truyền tệp và keepalive chạy ở đây.
- `CLOSING` = đã gửi/nhận `BYE`, chờ đóng socket.

### 4.1 Preface xác thực (2 frame, phiên bản 2)

```
   Client A                                        Server B
       |                                               |
       |  TCP connect (SYN / SYN-ACK / ACK)            |
       |---------------------------------------------->|
       |  HELLO {v:2, username:A, nonce_A}             |
       |---------------------------------------------->|
       |                                               |  K_AB = /session-key
       |                                               |  prk = HMAC(K_AB,
       |                                               |    "STRP-S|"||nonce_A||
       |                                               |    nonce_B||"|"||A||"|"||B)
       |  HELLO_ACK {v:2, username:B, nonce_B, proof}  |
       |<----------------------------------------------|
       |  prk = ...; kiểm proof                         |
       |============ READY: mọi frame sau đây mã hóa ===|
```

- `nonce_A`, `nonce_B`: 16 byte ngẫu nhiên mới **mỗi kết nối**, gửi dạng 32 ký tự hex.
- `proof = HMAC-SHA256(prk, b"proof-B")` dạng 64 ký tự hex; A kiểm bằng
  `hmac.compare_digest`; sai → đóng + log `auth_fail` (không gửi plaintext).
- A chứng minh mình có `K_AB` bằng **frame mã hóa đầu tiên**; B kiểm tag, sai → đóng + log
  `bad_mac`.
- Sau preface: sinh `k_enc_*`, `k_mac_*`, `salt_*` cho từng hướng (mục 5) và bật mã hóa.
- `HELLO`/`HELLO_ACK` không bao giờ được gửi lại sau `READY`; nếu nhận → `bad_frame`, đóng.

### 4.2 Chat relay qua tracker

```
Peer A -- POST /relay {target?|channel?, text} --> Tracker
Tracker -- xác định sender từ cookie; chọn recipient --> queue[user]
Peer B -- GET /relay-inbox?since=&wait= --> Tracker
Peer B -- ghi vào inbox cục bộ --> Browser long-poll /inbox
```

- Tin riêng chỉ vào hàng đợi của `target`; tin kênh chỉ vào hàng đợi thành viên khác sender;
  broadcast toàn mạng vào mỗi peer online khác sender đúng một lần.
- Tracker không tin trường `sender` trong body và không ghi `text` vào log.

### 4.3 File (kết nối riêng cho mỗi lần gửi)

```
Sender                                          Receiver
  |  TCP connect --------------------------------->|
  |  HELLO / HELLO_ACK (preface)                   |
  |  FILE_META {transfer_id, name, size, sha256, chunk_size, chunks}
  |----------------------------------------------->|
  |  FILE_CHUNK [idx=0][64KB]                      |
  |  FILE_CHUNK [idx=1][...]                       |
  |  ...                                           |
  |----------------------------------------------->|
  |  FILE_ACK {transfer_id, next_chunk, received}  |  (định kỳ)
  |<-----------------------------------------------|
  |  FILE_DONE {transfer_id}                       |
  |----------------------------------------------->|
  |                                               |  kiểm sha256
  |  FILE_ACK {transfer_id, ok:true, verified:true, sha256} |
  |<-----------------------------------------------|
```

- Mỗi file mở **kết nối TCP riêng** (HELLO/HELLO_ACK); chat không dùng P2P.
- `chunk_size = 65536`; `chunks = ceil(size / chunk_size)`.
- Mỗi `FILE_CHUNK` có `chunk_index` 0..N-1; `FILE_ACK {transfer_id, next_chunk, ok}`
  gửi **mỗi chunk**. Cửa sổ gửi tối đa **8 chunk chưa ACK** (flow control tầng ứng dụng).
- Sender chỉ tăng `transferred` sau ACK hợp lệ, theo số byte của các chunk đã xác nhận.
- `FILE_DONE` → bên nhận kiểm sha256 toàn file:
  - khớp → `FILE_ACK {ok:true, verified:true, sha256:<digest>}`;
  - lệch → xóa `.part`, `ERROR {code:"checksum"}`, đóng.
- Sender chỉ chuyển `done` khi ACK cuối có đúng `transfer_id`, `verified:true` và digest khớp.
- Nhận xong ghi system message `[file] <filename>` với `id = transfer_id` để UI tạo link
  `/download?id=`.

---

## 5. Dẫn xuất khóa

Tracker giữ `master_secret = secrets.token_bytes(32)` **trong bộ nhớ**, sinh mới mỗi lần khởi
động, không log, không ghi đĩa. Khóa cặp **stateless**:

```
K_AB = HMAC-SHA256(master_secret,
                   b"STRP-K|" + min(A,B) + b"|" + max(A,B))
```

- Peer gọi `POST /session-key {"peer": X}` **kèm cookie tracker**; tracker lấy danh tính người
  gọi từ cookie, **không nhận `caller` từ body**. Vì vậy Alice chỉ lấy được `K_{Alice,X}`,
  không lấy được `K_{Bob,Carol}`. Peer lạ → `404`; thiếu cookie → `401`.
- Peer cache `K_AB` theo tên peer trong bộ nhớ; xóa khi `login`/`logout`; không ghi đĩa/log.
- Hai phía gọi cùng route nên nhận cùng `K_AB`.

Từ `K_AB` và hai nonce:

```
prk     = HMAC-SHA256(K_AB, b"STRP-S|" + nonce_A + nonce_B
                       + b"|" + A + b"|" + B)
k_enc   = HMAC-SHA256(prk, b"enc|"  + dir)
k_mac   = HMAC-SHA256(prk, b"mac|"  + dir)
salt4   = HMAC-SHA256(prk, b"salt|" + dir)[:4]
```

- `dir = "ab"` cho A→B, `"ba"` cho B→A. A gửi bằng `ab`, nhận bằng `ba`; B ngược lại.
- `nonce_A/nonce_B` mới mỗi kết nối ⇒ `prk`, khóa và salt **đổi mỗi kết nối**.
- Khóa mã hóa và khóa MAC tách riêng; hai hướng khác khóa nên không phản xạ frame.
- `K_AB` **không lưu ở tracker**; tracker chỉ giữ master để tính lại khi được hỏi.

---

## 6. Mã hóa từng frame

### 6.1 Bố trí

```
+----------------+-----------+----------------------+----------+
| length (4B BE) | type (1B) |   ciphertext         | tag (16B)|
+----------------+-----------+----------------------+----------+
```

- `length = 1 + len(ciphertext) + 16`.
- `MAX_PLAINTEXT = MAX_FRAME - 1 - 16 = 4 MiB - 17`; vượt → lỗi **trước khi mã hóa**.
- **Nonce không truyền**: `nonce = salt4 || counter(8B BE)`, counter bắt đầu 0 và tăng 1
  mỗi frame trên **hướng tương ứng**; counter không gửi trên dây.
- **AAD** = 5 byte đầu `[length][type]`; nhờ đó sửa length/type đều làm tag sai.

### 6.2 Keystream + encrypt-then-MAC (stdlib)

```
keystream = SHAKE-256(k_enc || nonce).digest(len(plaintext))
ciphertext = plaintext XOR keystream          # XOR bằng int.from_bytes
tag = HMAC-SHA256(k_mac, aad || nonce || ciphertext)[:16]
```

- Máy nhận **kiểm tag trước** bằng `hmac.compare_digest`, **chỉ khi tag đúng** mới tăng
  counter và giải mã. Nhờ vậy replay/mất frame/đảo frame/sửa gói đều thành `bad_mac` và
  kết nối bị đóng; không có trạng thái nào bị cập nhật trước khi xác thực.
- Vì TCP giữ thứ tự, counter ngầm định đủ thay cho số sequence trên dây.
- **Send-lock:** lấy counter + mã hóa + `sendall` nằm trong cùng một lock của kết nối, vì
  chat, `PING`, `FILE_CHUNK` có thể gọi từ nhiều thread. Sai thứ tự counter = tag sai.
- Không bao giờ mã hóa lại cùng `(key, nonce)`; TCP retransmit gửi lại đúng byte đã mã hóa.

### 6.3 Thứ tự xử lý khi nhận

1. Đọc `length`; kiểm `1 ≤ length ≤ MAX_FRAME`; sai → đóng ngay (không đọc payload).
2. Đọc đủ `length` byte.
3. Nếu type là `HELLO`/`HELLO_ACK` sau `READY` → `bad_frame`, đóng.
4. Dựng nonce từ counter **kỳ vọng của mình**; kiểm tag; sai → `bad_mac`, đóng.
5. Chỉ khi tag đúng: tăng `last_counter`, giải mã, dispatch theo type.
6. Counter không khớp (replay, thiếu, đảo) ⇒ tag sai vì nonce khác ⇒ đóng.

### 6.4 Chống tái sử dụng nonce

| Frame | Khóa | Nonce | Kết luận |
|---|---|---|---|
| A→B frame thứ i | `k_enc_ab`/`k_mac_ab` | `salt4_ab ‖ i` | `i` tăng ⇒ nonce khác nhau |
| B→A frame thứ j | `k_enc_ba`/`k_mac_ba` | `salt4_ba ‖ j` | khóa khác hướng ⇒ không đụng A→B |
| Kết nối mới | khóa/salt mới | counter lại từ 0 | khóa mới ⇒ nonce cũ vô hại |
| TCP retransmit | giữ nguyên | giữ nguyên | **không mã hóa lại** |

- Đây là **AEAD giáo dục** do ràng buộc chỉ dùng thư viện chuẩn; thực tế dùng
  AES-GCM/ChaCha20-Poly1305. Không có forward secrecy, không rekey, không PKI.
- Kênh HTTP (browser↔peer, peer↔tracker) vẫn plaintext. Vì chat đi qua tracker nên nội dung
  chat **không được mã hóa đầu-cuối** và tracker phải thấy plaintext để định tuyến. AEAD hiện
  tại chỉ bảo vệ frame truyền tệp/keepalive trên TCP P2P; tracker biết `K_AB` vì giữ master.
  Đây là các **giới hạn** đã ghi trong `DECISIONS.md`.

---

## 7. Mã lỗi (`ERROR.code`)

| `code` | Khi nào |
|---|---|
| `bad_version` | `HELLO.v` khác `2`. |
| `unknown_peer` | Không biết peer trong tracker. |
| `file_error` | Frame file sai/không đúng thứ tự. |
| `too_large` | File vượt `MAX_FILE`. |
| `no_meta` | Nhận chunk/done trước `FILE_META`. |
| `checksum` | sha256 lệch; `.part` bị xóa. |

- Lỗi trước `READY` (bad version/unknown peer) có thể là `ERROR` plaintext; sau `READY` mọi
  `ERROR` đều được mã hóa.
- Tag sai/replay/sửa gói không gửi `ERROR`: log `bad_mac` rồi **đóng kết nối** để tránh oracle.

---

## 8. Heartbeat, retry & timeout

- Presence chính qua UDP 8.1 (`hb` mỗi 5 s, `bye`); peer offline khi quá
  `PEER_TTL = 15 s`. `POST /heartbeat` HTTP giữ làm dự phòng khi UDP không khả dụng.
- P2P `PING` mỗi `PING_INTERVAL = 20 s`, chờ `PONG` tối đa `PING_TIMEOUT = 30 s`;
  `PING`/`PONG` đi qua `SecureChannel` và cùng send-lock với file. Quá hạn → đóng
  kết nối; lần gửi sau mở handshake v2 mới (nonce mới, khóa phiên mới, counter = 0).
- Handshake/frame lỗi: xóa `K_AB` cache của peer, lấy lại từ tracker **đúng một lần**, thử
  lại; vẫn lỗi → `502`. Không tái dùng `SecureChannel` cũ sau lỗi.
- Kết nối file: nếu không có `FILE_CHUNK`/`FILE_ACK` trong `TRANSFER_TIMEOUT = 60 s` → hủy,
  xóa `.part`; đóng kết nối giữa chừng cũng dọn `.part`.
- Preface: chờ `HELLO_ACK` tối đa `HELLO_TIMEOUT = 3 s`.

---

## 8.1 UDP presence (heartbeat + discovery)

> Chỉ dùng cho **hiện diện** (B8); chat đi HTTP relay, file đi TCP P2P. Datagram JSON
> UTF-8 **≤ 512 byte**:
> `{"v":1,"t":"hb"|"bye"|"discover"|"discover_reply","user","seq","ts","mac"}`.

| `t` | Hướng | Ý nghĩa |
|---|---|---|
| `hb` | peer → tracker:9001 | heartbeat mỗi **5 s**. |
| `bye` | peer → tracker:9001 | báo offline ngay. |
| `discover` | peer broadcast (`SO_BROADCAST`) → 9001 | tìm tracker. |
| `discover_reply` | tracker → peer (unicast) | `{"http_url": ...}`. |

- `mac = HMAC-SHA256(hb_key, "user|seq|ts|t")` dạng hex; `hb_key` do tracker cấp
  **32 byte ngẫu nhiên (64 ký tự hex)** trong phản hồi `/submit-info`, **không log**.
- Tracker **bỏ** datagram nếu: sai `mac`; `seq <= seq` đã thấy; `|ts - now| > 30 s`;
  IP nguồn khác IP đã đăng ký.
- Offline: không nhận `hb` quá **15 s** (`PEER_TTL` mới, thay 60 s); `bye` → offline ngay.
- Tracker UDP listener: **1 thread** với timeout, cổng mặc định **9001**.

---

## 9. Ví dụ byte thật (sinh từ code)

### 9.1 Plaintext trước mã hóa — `MSG` với `{"text":"hi"}` (13 byte)

```
00 00 00 0e 10
7b 22 74 65 78 74 22 3a 22 68 69 22 7d
```

| Byte | Ý nghĩa |
|---|---|
| `00 00 00 0e` | length = 14 = 1 + 13 |
| `10` | `MSG` (0x10) |
| `7b 22 ... 7d` | `{"text":"hi"}` (đọc được) |

### 9.2 Cùng `MSG` sau mã hóa (khóa/nonce ví dụ cố định, chỉ để đối chiếu)

```
00 00 00 1e 10
ce 75 6b f2 0d 5d 9e 95 67 7c 7a fe d6 38 40 22
f0 f6 81 61 81 6b 0e c9 10 94 72 37 17
```

| Byte | Ý nghĩa |
|---|---|
| `00 00 00 1e` | length = 30 = 1 + 13 + 16 |
| `10` | `MSG` (AAD) |
| `ce 75 ... 72` | ciphertext 13 byte (không đọc được) |
| `37 17` (2 byte cuối) | một phần tag 16 byte |

Gửi lại **cùng plaintext** trên cùng kênh cho frame thứ hai (counter = 1) ra ciphertext khác:

```
00 00 00 1e 10
13 d3 80 d5 70 fb b4 9d 37 9b 36 b0 31 2d 66 93
42 16 f2 6b dd ad 93 2b 72 8c 2e 21 c7
```

- Ví dụ sinh bằng `p2p/secure.py` với key/nonce giả lập; **không dùng khóa này trong chạy thật**.
- `scripts/sniff_demo.py` gửi PING có marker qua kênh P2P và chứng minh byte bắt được không
  chứa plaintext; demo này kiểm phạm vi file/keepalive, không tuyên bố E2EE cho chat relay.

---

## 10. Checklist cài đặt lại

1. TCP listen + accept; mỗi kết nối có bộ đệm đọc.
2. `recv_exact(4)` → length; kiểm `1 ≤ length ≤ MAX_FRAME`; `recv_exact(length)`.
3. Lấy `K_AB` từ `POST /session-key` bằng danh tính cookie; cache theo peer.
4. Preface: `HELLO {v:2, nonce_A}` → `HELLO_ACK {v:2, nonce_B, proof}`; kiểm proof
   bằng `compare_digest`.
5. Tính `prk`, `k_enc_*`, `k_mac_*`, `salt_*` cho `ab`/`ba`; khóa hai hướng khác nhau.
6. Mỗi hướng có counter; **send-lock** quanh counter + mã hóa + `sendall`; kiểm tag
   **trước** khi tăng counter/giải mã.
7. Chat: HTTP relay tại tracker; sender từ cookie, receiver long-poll; không log plaintext.
8. File: kết nối mới + preface, `FILE_META` → `FILE_CHUNK` 64KB → `FILE_DONE`; ACK/ERROR
   cũng mã hóa; kiểm sha256.
9. `PING`/`PONG` mã hóa; replay/sửa gói/plaintext sau `READY` → đóng kết nối.
10. Mọi lỗi sau `READY` → `ERROR` mã hóa hoặc đóng; không log khóa/nonce/plaintext.

---

## 11. Kiểm thử tham chiếu

- `tests/test_frame.py` — round-trip, length biên, type lạ.
- `tests/test_secure.py` — round-trip mọi type/kích thước, lật bit, replay/mất/đảo frame,
  sai khóa/hướng, nonce 10.000 frame, MITM relay, forged peer, proof sai 502,
  `/session-key` 401/404/cách ly, 3×50 đồng thời + PING/PONG, file 5MB.
- `tests/test_file_transfer.py` — chunk 64KB, sha256 khớp/lệch, 8MB không HoL.
- `tests/test_peer_chat.py` — chat/routing/broadcast và tải đồng thời.
- `tests/test_proxy.py` — proxy Host routing, long-poll, cookie theo Host.
