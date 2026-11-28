"use strict";

const state = {
  username: null,
  started: false,
  polling: false,
  lastSeq: 0,
  messages: [],
  seen: new Set(),
  peers: [],
  channels: [],
  unread: {},
  conversation: { kind: "all", target: "", key: "all", title: "Tất cả" },
  backoff: 1000,
  desktop: false,
};

let peerTimer = null;
let channelTimer = null;
let fileTimer = null;

const el = (id) => document.getElementById(id);

function showLogin() {
  state.username = null;
  state.started = false;
  state.polling = false;
  if (peerTimer) clearInterval(peerTimer);
  if (channelTimer) clearInterval(channelTimer);
  if (fileTimer) clearInterval(fileTimer);
  peerTimer = null;
  channelTimer = null;
  fileTimer = null;
  el("chat-view").hidden = true;
  el("login-form").hidden = false;
}

function showChat() {
  el("login-form").hidden = true;
  el("chat-view").hidden = false;
  el("notify-btn").hidden = !("Notification" in window)
    || Notification.permission === "granted";
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    credentials: "same-origin",
    ...options,
  });
  if (response.status === 401) {
    showLogin();
    throw new Error("unauthorized");
  }
  if (!response.ok) {
    const text = await response.text();
    throw new Error(text || String(response.status));
  }
  return response.json();
}

function post(path, data) {
  return api(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });
}

async function whoami() {
  try {
    const data = await api("/whoami");
    state.username = data.username;
    showChat();
    start();
  } catch (error) {
    showLogin();
  }
}

async function login(event) {
  event.preventDefault();
  const username = el("username").value.trim();
  const password = el("password").value;
  if (!username || !password) {
    el("login-error").textContent = "Nhập đủ tên và mật khẩu.";
    return;
  }
  try {
    const data = await post("/login", { username, password });
    state.username = data.username;
    el("login-error").textContent = "";
    showChat();
    start();
  } catch (error) {
    el("login-error").textContent =
      "Sai tên đăng nhập hoặc mật khẩu.";
  }
}

function start() {
  if (state.started) return;
  state.started = true;
  refreshPeers();
  refreshChannels();
  poll();
  peerTimer = setInterval(refreshPeers, 5000);
  channelTimer = setInterval(refreshChannels, 10000);
}

async function refreshPeers() {
  try {
    const data = await api("/peers");
    state.peers = data.peers;
    renderPeers();
  } catch (error) {
    if (!state.username) return;
  }
}

async function refreshChannels() {
  try {
    const data = await api("/channels");
    state.channels = data.channels;
    renderChannels();
  } catch (error) {
    if (!state.username) return;
  }
}

function makeBadge(key) {
  const count = state.unread[key] || 0;
  if (!count) return null;
  const badge = document.createElement("span");
  badge.className = "badge";
  badge.textContent = String(count);
  return badge;
}

function renderPeers() {
  const list = el("peer-list");
  list.textContent = "";
  for (const peer of state.peers) {
    const item = document.createElement("li");
    item.className = "peer";
    const dot = document.createElement("span");
    // /peers only lists users who are online, even without a P2P link.
    dot.className = "dot on";
    item.appendChild(dot);
    item.appendChild(document.createTextNode(peer.username));
    const badge = makeBadge("direct:" + peer.username);
    if (badge) item.appendChild(badge);
    item.addEventListener("click", () => {
      selectConversation("direct", peer.username, peer.username);
    });
    list.appendChild(item);
  }
}

function renderAllButton() {
  const button = el("all-btn");
  button.textContent = "Tất cả";
  const badge = makeBadge("all");
  if (badge) button.appendChild(badge);
}

function renderChannels() {
  const list = el("channel-list");
  list.textContent = "";
  for (const channel of state.channels) {
    const item = document.createElement("li");
    item.appendChild(
      document.createTextNode("# " + channel.name)
    );
    const badge = makeBadge("channel:" + channel.name);
    if (badge) item.appendChild(badge);
    item.addEventListener("click", () => {
      selectConversation("channel", channel.name,
        "# " + channel.name);
    });
    list.appendChild(item);
  }
  renderAllButton();
}

function selectConversation(kind, target, title) {
  const key = kind === "all" ? "all" : kind + ":" + target;
  state.conversation = { kind, target, key, title };
  state.unread[key] = 0;
  el("conversation-title").textContent = title;
  renderPeers();
  renderChannels();
  renderMessages(true);
  updateTitle();
}

function messageKey(message) {
  if (message.to) {
    return "direct:" + (message.sender === state.username
      ? message.to : message.sender);
  }
  if (message.channel) return "channel:" + message.channel;
  return "all";
}

function renderMessage(message) {
  const item = document.createElement("li");
  item.className = message.sender === state.username
    ? "mine" : "other";
  const meta = document.createElement("div");
  meta.className = "meta";
  const time = new Date(message.ts * 1000).toLocaleTimeString();
  meta.textContent = message.sender + " · " + time;
  const text = document.createElement("div");
  text.className = "text";
  if (message.text.startsWith("[file] ")) {
    if (message.direction === "in") {
      const link = document.createElement("a");
      link.className = "file-link";
      link.href = "/download?id=" + encodeURIComponent(message.id);
      link.textContent = message.text.slice(7);
      text.appendChild(link);
    } else {
      text.textContent = "Đã gửi tệp: " + message.text.slice(7);
    }
  } else {
    text.textContent = message.text;
  }
  item.appendChild(meta);
  item.appendChild(text);
  return item;
}

function renderMessages(scroll) {
  const list = el("message-list");
  list.textContent = "";
  for (const message of state.messages) {
    if (messageKey(message) !== state.conversation.key) continue;
    list.appendChild(renderMessage(message));
  }
  if (scroll) list.scrollTop = list.scrollHeight;
}

function appendMessage(message) {
  if (state.seen.has(message.id)) return;
  state.seen.add(message.id);
  state.messages.push(message);
  const key = messageKey(message);
  const list = el("message-list");
  if (key === state.conversation.key) {
    const atBottom = list.scrollHeight - list.scrollTop
      - list.clientHeight < 40;
    list.appendChild(renderMessage(message));
    if (atBottom) list.scrollTop = list.scrollHeight;
  } else {
    state.unread[key] = (state.unread[key] || 0) + 1;
    renderPeers();
    renderChannels();
  }
  if (message.sender !== state.username) notify(message);
  updateTitle();
}

function notify(message) {
  if (!state.desktop || document.hasFocus()) return;
  if (!("Notification" in window)) return;
  new Notification(message.sender, { body: message.text });
}

function updateTitle() {
  const total = Object.values(state.unread)
    .reduce((sum, value) => sum + value, 0);
  document.title = (total > 0 && !document.hasFocus())
    ? "(" + total + ") Chat" : "Chat";
}

function setNetStatus(connected, retryMs) {
  if (connected) {
    el("net-status").textContent = "Đã kết nối";
  } else {
    const seconds = Math.max(1, Math.ceil(retryMs / 1000));
    el("net-status").textContent =
      "Mất kết nối (thử lại sau " + seconds + "s)";
  }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function poll() {
  if (state.polling) return;
  state.polling = true;
  while (state.polling && state.username) {
    try {
      const data = await api(
        "/inbox?since=" + state.lastSeq + "&wait=20"
      );
      for (const message of data.messages) {
        appendMessage(message);
      }
      state.lastSeq = data.last_seq;
      state.backoff = 1000;
      setNetStatus(true, 0);
    } catch (error) {
      if (!state.username) break;
      setNetStatus(false, state.backoff);
      await sleep(state.backoff);
      state.backoff = Math.min(state.backoff * 2, 10000);
    }
  }
  state.polling = false;
}

async function sendMessage(event) {
  event.preventDefault();
  const input = el("message-input");
  const error = el("message-error");
  error.textContent = "";
  const text = input.value.trim();
  if (!text) {
    error.textContent = "Tin nhắn rỗng.";
    return;
  }
  if (text.length > 4000) {
    error.textContent = "Tối đa 4000 ký tự.";
    return;
  }
  const { kind, target } = state.conversation;
  try {
    if (kind === "direct") {
      await post("/send-peer", { target, text });
    } else if (kind === "channel") {
      await post("/broadcast-peer", { text, channel: target });
    } else {
      await post("/broadcast-peer", { text });
    }
    input.value = "";
  } catch (errorObject) {
    error.textContent = "Không gửi được. Kiểm tra kết nối.";
  }
}

async function createChannel(event) {
  event.preventDefault();
  const input = el("channel-name");
  const name = input.value.trim();
  if (!name) return;
  try {
    await post("/channels", { name });
    input.value = "";
    await refreshChannels();
  } catch (error) {
    el("message-error").textContent = "Không tạo được kênh.";
  }
}

async function logout() {
  try {
    await post("/logout", {});
  } catch (error) {
    if (state.username) return;
  }
  location.reload();
}

async function enableNotifications() {
  if (!("Notification" in window)) return;
  const permission = await Notification.requestPermission();
  state.desktop = permission === "granted";
  el("notify-btn").hidden = state.desktop;
}

function readFileBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const text = String(reader.result);
      resolve(text.split(",", 2)[1] || "");
    };
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(file);
  });
}

function pollFile(transferId) {
  if (fileTimer) clearInterval(fileTimer);
  const progress = el("file-progress");
  const status = el("file-status");
  const tick = async () => {
    try {
      const info = await api(
        "/file-status?id=" + encodeURIComponent(transferId)
      );
      progress.value = info.progress_pct;
      status.textContent = info.state + " " + info.progress_pct + "%";
      if (info.state === "done" || info.state === "failed") {
        clearInterval(fileTimer);
        fileTimer = null;
        status.textContent = info.state === "done"
          ? "Đã gửi tệp." : "Gửi tệp thất bại.";
      }
    } catch (error) {
      clearInterval(fileTimer);
      fileTimer = null;
      status.textContent = "Mất kết nối khi gửi tệp.";
    }
  };
  fileTimer = setInterval(tick, 500);
  tick();
}

async function uploadFile() {
  const input = el("file-input");
  const progress = el("file-progress");
  const status = el("file-status");
  progress.value = 0;
  status.textContent = "";
  if (!input.files || input.files.length === 0) {
    status.textContent = "Chọn tệp trước.";
    return;
  }
  if (state.conversation.kind !== "direct") {
    status.textContent = "Chọn một peer để gửi tệp.";
    return;
  }
  const file = input.files[0];
  if (file.size > 50 * 1024 * 1024) {
    status.textContent = "Tệp vượt 50MB.";
    return;
  }
  status.textContent = "Đang đọc tệp...";
  try {
    const data = await readFileBase64(file);
    const result = await post("/upload", {
      target: state.conversation.target,
      filename: file.name,
      size: file.size,
      data_b64: data,
    });
    pollFile(result.transfer_id);
  } catch (error) {
    status.textContent = "Không gửi được tệp.";
  }
}

el("login-form").addEventListener("submit", login);
el("message-form").addEventListener("submit", sendMessage);
el("channel-form").addEventListener("submit", createChannel);
el("logout-btn").addEventListener("click", logout);
el("all-btn").addEventListener("click", () => {
  selectConversation("all", "", "Tất cả");
});
el("notify-btn").addEventListener("click", enableNotifications);
el("file-upload").addEventListener("click", uploadFile);
el("message-input").addEventListener("keydown", (event) => {
  if (event.key === "Enter" && !event.shiftKey) {
    event.preventDefault();
    el("message-form").requestSubmit();
  }
});
window.addEventListener("focus", updateTitle);
window.addEventListener("blur", updateTitle);
whoami();
