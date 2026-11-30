// Static dashboard: an LK3/1 client of the Nurse Station over MQTT/WebSocket.
// No server besides the public broker; the demo key is published next to this page.
import mqtt from "./vendor/mqtt.esm.js";
import { loadPqc, Event, frameName, IDENTITY_SIZE } from "./pqc.js";

// Same policy as firmware/common/pqc_link.cpp. SILENCE_MS is wall-clock time here; a slow
// Wokwi tab sends its 2 s status far less often.
const RETRY_MS = 8000, KEY_RETRY_MS = 45000, HANDSHAKE_MS = 120000, SILENCE_MS = 60000, STALE_MS = 10000;
const CHART_MS = 10 * 60 * 1000, LOG_ROWS = 200;
const $ = (id) => document.getElementById(id);
const encoder = new TextEncoder(), decoder = new TextDecoder();

// ---------- key loading ----------
function parseKey(text) {
  const key = JSON.parse(text);
  if (key.format !== "infus-pqc-dashboard-key/1" || !/^[\w-]+$/.test(key.prefix) || !/^wss?:\/\//.test(key.broker)) {
    throw new Error("Bukan berkas dashboard-key.json yang valid");
  }
  const identity = Uint8Array.from(atob(key.identity), (c) => c.charCodeAt(0));
  if (identity.length !== IDENTITY_SIZE) throw new Error("Panjang identitas salah");
  return { prefix: key.prefix, broker: key.broker, identity };
}

// The key is public on purpose: anyone who opens the dashboard can connect.
async function loadKey() {
  const response = await fetch(new URL("./dashboard-key.json", import.meta.url), { cache: "no-cache" });
  if (!response.ok) throw new Error(`dashboard-key.json tidak ditemukan (HTTP ${response.status})`);
  return parseKey(await response.text());
}

// ---------- view ----------
const view = {
  bed: null, bedAt: 0, history: [], counters: {},
  pill(id, text, state) { const el = $(id); el.textContent = text; el.className = `pill ${state}`; },
  event(text) {
    const li = document.createElement("li");
    li.textContent = `${new Date().toLocaleTimeString("id-ID")} — ${text}`;
    $("events").prepend(li);
    while ($("events").children.length > 100) $("events").lastChild.remove();
  },
  flash(id) {
    const el = $(id);
    if (!el) return;
    this.counters[id] = (this.counters[id] ?? 0) + 1;
    el.querySelector("span").textContent = this.counters[id];
    el.classList.add("flash");
    clearTimeout(el.timer);
    el.timer = setTimeout(() => el.classList.remove("flash"), 400);
  },
  log(topic, route, frame, content) {
    const type = frameName(frame);
    if (type === "DATA" && !$("log-data").checked) return;
    const row = document.createElement("tr");
    if (type !== "DATA") row.className = "hs";
    const cells = [new Date().toLocaleTimeString("id-ID"), topic, route, type, frame.length, content];
    for (const value of cells) {
      const td = document.createElement("td");
      td.textContent = value;
      row.append(td);
    }
    row.children[1].className = row.children[5].className = "mono";
    $("log").prepend(row);
    while ($("log").children.length > LOG_ROWS) $("log").lastChild.remove();
  },
  telemetry(bed) {
    const previous = this.bed;
    this.bed = bed;
    this.bedAt = Date.now();
    this.history.push([this.bedAt, bed.ml]);
    while (this.history.length && this.history[0][0] < this.bedAt - CHART_MS) this.history.shift();
    $("m-ml").textContent = bed.ml.toFixed(0);
    $("m-mlh").textContent = bed.mlh.toFixed(0);
    $("m-tilt").textContent = bed.tilt.toFixed(0);
    $("m-clamp").textContent = bed.clamp ? "TUTUP" : "BUKA";
    const flags = [];
    if (bed.fall) flags.push(["PASIEN JATUH", ""]);
    if (bed.fast) flags.push(["ALIRAN BERLEBIH", ""]);
    if (bed.call) flags.push(["PANGGILAN PASIEN", "warn"]);
    if (bed.low) flags.push(["INFUS HAMPIR HABIS", "warn"]);
    if (!bed.bag) flags.push(["Kantong infus belum digantung (beban HX711 0 kg)", "warn"]);
    if (bed.pos) flags.push(["Pasien duduk/bangun", "warn"]);
    if (!bed.imu) flags.push(["MPU6050 tidak terbaca", "warn"]);
    if (!flags.length) flags.push(["Normal", "ok"]);
    $("flags").replaceChildren(...flags.map(([text, kind]) => {
      const span = document.createElement("span");
      span.className = `flag ${kind}`;
      span.textContent = text;
      return span;
    }));
    const labels = { fall: "Pasien jatuh", fast: "Aliran berlebih, klem ditutup lokal", call: "Pasien memanggil perawat", low: "Infus hampir habis" };
    for (const [key, text] of Object.entries(labels)) {
      if (bed[key] && !previous?.[key]) this.event(`ALARM Ranjang 01: ${text}`);
    }
    if (previous && previous.clamp !== bed.clamp) this.event(`Klem infus ${bed.clamp ? "ditutup" : "dibuka"}`);
    this.chart();
  },
  freshness() {
    if (!this.bed) return;
    const age = (Date.now() - this.bedAt) / 1000;
    this.pill("bed-fresh", age * 1000 > STALE_MS ? `Data terlambat (${age.toFixed(0)} s)` : `diperbarui ${age.toFixed(0)} s lalu`,
      age * 1000 > STALE_MS ? "bad" : "on");
  },
  chart() {
    const canvas = $("chart");
    const w = canvas.clientWidth, h = canvas.clientHeight;
    if (!w || !h) return;
    const scale = window.devicePixelRatio || 1;
    const width = Math.round(w * scale), height = Math.round(h * scale);
    if (canvas.width !== width) canvas.width = width;
    if (canvas.height !== height) canvas.height = height;
    const g = canvas.getContext("2d"), pad = 38, top = 12, bottom = h - 24;
    g.setTransform(scale, 0, 0, scale, 0, 0);
    const style = getComputedStyle(document.documentElement);
    g.clearRect(0, 0, w, h);
    g.font = `12px ${style.getPropertyValue("--ui-font")}`;
    g.fillStyle = style.getPropertyValue("--muted");
    g.strokeStyle = style.getPropertyValue("--border");
    const now = Date.now(), max = Math.max(100, ...this.history.map(([, ml]) => ml)) * 1.1;
    for (let i = 0; i <= 4; i++) {
      const y = top + (bottom - top) * i / 4;
      g.beginPath(); g.moveTo(pad, y); g.lineTo(w - 8, y); g.stroke();
      g.fillText((max * (1 - i / 4)).toFixed(0), 2, y + 4);
    }
    g.fillText("−10 menit", pad, h - 5);
    g.textAlign = "right";
    g.fillText("sekarang", w - 8, h - 5);
    g.textAlign = "left";
    if (this.history.length < 2) return;
    g.strokeStyle = style.getPropertyValue("--accent");
    g.lineWidth = 2;
    g.beginPath();
    let firstX, lastX;
    this.history.forEach(([t, ml], i) => {
      const x = pad + (w - pad - 8) * Math.max(0, 1 - (now - t) / CHART_MS);
      const y = bottom - (bottom - top) * ml / max;
      if (i === 0) firstX = x;
      i ? g.lineTo(x, y) : g.moveTo(x, y);
      lastX = x;
    });
    g.stroke();
    g.lineTo(lastX, bottom);
    g.lineTo(firstX, bottom);
    g.closePath();
    const fill = g.createLinearGradient(0, top, 0, bottom);
    fill.addColorStop(0, style.getPropertyValue("--chart-fill"));
    fill.addColorStop(1, "transparent");
    g.fillStyle = fill;
    g.fill();
    g.lineWidth = 1;
  },
};

// ---------- PQC client of the Nurse Station ----------
async function main() {
  const key = await loadKey();
  $("start-panel").hidden = true;
  $("app").hidden = false;
  $("prefix").textContent = `${key.prefix}/`;

  const pqc = await loadPqc();
  const channel = pqc.channel(false, key.identity);
  key.identity.fill(0);
  const topics = {
    bedUp: `${key.prefix}/ranjang01/up`, bedDown: `${key.prefix}/ranjang01/down`,
    dashUp: `${key.prefix}/dashboard/up`, dashDown: `${key.prefix}/dashboard/down`,
  };
  const routes = {
    [topics.bedUp]: ["Ranjang → Stasiun", "a-bed-up"], [topics.bedDown]: ["Stasiun → Ranjang", "a-bed-down"],
    [topics.dashUp]: ["Dashboard → Stasiun", "a-dash-up"], [topics.dashDown]: ["Stasiun → Dashboard", "a-dash-down"],
  };
  const state = { online: false, pending: false, sentKey: false, up: false, handshakeAt: 0, retryAt: 0, keyAt: 0, heardAt: 0, last: null };

  const client = mqtt.connect(key.broker, {
    clientId: `infus-dashboard-${crypto.getRandomValues(new Uint32Array(1))[0].toString(16)}`,
    clean: true, keepalive: 60, reconnectPeriod: 3000, connectTimeout: 10000,
  });

  const publish = (frame) => client.publish(topics.dashUp, frame, { qos: 0, retain: false });
  const sessionPill = () => {
    if (state.up) view.pill("pill-session", `Sesi PQC aktif · ${channel.status().id.slice(0, 8)}…`, "on");
    else if (state.pending) view.pill("pill-session", "Sesi PQC: handshake…", "wait");
    else view.pill("pill-session", "Sesi PQC: tidak aktif", "off");
  };
  const lose = (why) => {
    if (!state.up) return;
    state.up = false;
    view.event(`Sesi PQC dengan Nurse Station berakhir (${why})`);
  };
  const startHandshake = () => {
    const hello = channel.begin();
    state.pending = !!hello;
    state.handshakeAt = state.retryAt = Date.now();
    state.sentKey = false;
    if (hello) publish(hello);
    sessionPill();
  };

  client.on("connect", () => {
    state.online = true;
    view.pill("pill-broker", `Broker: ${new URL(key.broker).host}`, "on");
    client.subscribe(`${key.prefix}/#`, { qos: 0 });
    lose("MQTT tersambung ulang");
    channel.reset();
    startHandshake();
    view.event("Tersambung ke broker; handshake ML-KEM-512 + FN-DSA-512 dimulai");
  });
  client.on("close", () => {
    if (state.online) view.event("Koneksi broker terputus; kunci sesi dihapus");
    state.online = state.pending = false;
    lose("MQTT terputus");
    channel.reset();
    view.pill("pill-broker", "Broker: terputus, mencoba lagi…", "bad");
    sessionPill();
  });

  client.on("message", (topic, payload, packet) => {
    const frame = new Uint8Array(payload);
    const [route, arrow] = routes[topic] ?? ["?", null];
    view.flash(arrow);
    if (packet.retain || topic !== topics.dashDown) {
      const type = frameName(frame);
      const note = topic === topics.dashUp ? "dikirim dashboard ini"
        : type === "DATA" ? "terenkripsi; sesi milik ranjang ↔ stasiun" : `${type} (handshake terbuka, tanpa rahasia)`;
      view.log(topic, route, frame, note);
      return;
    }
    // The station answers each resent M1/M3 again; one copy is enough for a client.
    if (state.last && state.last.length === frame.length && state.last.every((b, i) => b === frame[i])) {
      view.log(topic, route, frame, "duplikat, diabaikan");
      return;
    }
    state.last = frame;
    const { event, reply, plain } = channel.receive(frame);
    if (event === Event.Rejected) {
      view.log(topic, route, frame, "DITOLAK: tanda tangan/tag/replay/fase tidak sah");
      return;
    }
    if (event === Event.Send) {
      view.log(topic, route, frame, "tanda tangan FN-DSA stasiun sah → kirim M3");
      state.retryAt = state.keyAt = Date.now();
      state.sentKey = true;
      publish(reply);
    } else if (event === Event.Established) {
      state.pending = false;
      state.up = true;
      state.heardAt = Date.now();
      view.log(topic, route, frame, "kunci terkonfirmasi → sesi aktif");
      view.event(`Sesi PQC dengan Nurse Station terautentikasi (session ${channel.status().id})`);
    } else if (event === Event.Plaintext) {
      state.heardAt = Date.now();
      const text = decoder.decode(plain);
      view.log(topic, route, frame, `dibuka: ${text}`);
      handle(text);
    }
    sessionPill();
  });

  function handle(text) {
    if (text === '{"renew_session":true}') {
      if (!state.pending) { view.event("Stasiun meminta rekey; handshake baru"); startHandshake(); }
      return;
    }
    let message;
    try { message = JSON.parse(text); } catch { return; }
    if (message.t === "tel") view.telemetry(message);
    else if (message.t === "st") {
      $("station-status").textContent = `Nurse Station: sesi ranjang ${message.bed_link ? "aktif" : "tidak aktif"}, ` +
        `data ranjang terakhir ${message.bed_age >= 999 ? "belum ada" : `${message.bed_age} s lalu`}, ` +
        `buzzer ${message.buzzer ? "BERBUNYI" : "diam"}${message.muted ? " (dibisukan perawat)" : ""}.`;
    } else if (message.t === "cmd") {
      const what = message.cmd === "clamp" ? `klem ${message.on ? "TUTUP" : "BUKA"}` : "alarm DITANGANI";
      view.event(`Perawat di Nurse Station mengirim perintah #${message.id}: ${what}`);
    }
  }

  setInterval(() => {
    view.freshness();
    if (!state.online) return;
    const now = Date.now();
    channel.tick();
    if (state.up && !channel.status().active) lose("umur kunci habis");
    if (state.pending) {
      if (now - state.handshakeAt >= HANDSHAKE_MS) startHandshake();
      else if (now - state.retryAt >= RETRY_MS) {
        // Resend the exact pending bytes: M1 until the deadline (the station may still be
        // signing), M3 for KEY_RETRY_MS (a restarted station needs a fresh M1).
        const again = !state.sentKey || now - state.keyAt < KEY_RETRY_MS ? channel.retry() : null;
        if (again && again.length) { state.retryAt = now; publish(again); }
        else startHandshake();
      }
    } else if (!state.up || channel.renewalDue() || now - state.heardAt >= SILENCE_MS) {
      if (state.up && now - state.heardAt >= SILENCE_MS) view.event(`Stasiun diam ${SILENCE_MS / 1000} s; handshake ulang`);
      startHandshake();
    }
    sessionPill();
  }, 500);
  new ResizeObserver(() => view.chart()).observe($("chart"));
  document.fonts.ready.then(() => view.chart());
}

main().catch((error) => {
  $("start-panel").hidden = false;
  $("start-status").hidden = true;
  $("start-error").hidden = false;
  $("start-error").textContent = `Gagal memulai: ${error.message}`;
  console.error(error);
});
