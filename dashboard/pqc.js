// Browser/Node binding of the shared C++ LK3/1 Channel compiled to pqc.wasm
// (tools/pqc_build.py). Same code as the ESP32 firmware; only the RNG and clock differ.
export const Event = Object.freeze({ Rejected: 0, Send: 1, Established: 2, Plaintext: 3 });
export const IDENTITY_SIZE = 3139, SECRET_SIZE = 1345, PUBLIC_SIZE = 897;
const MAX_PACKET = 1519, MAX_MESSAGE = 160;

export async function loadPqc(source = new URL("./pqc.wasm", import.meta.url)) {
  const bytes = source instanceof Uint8Array || source instanceof ArrayBuffer
    ? source : await (await fetch(source)).arrayBuffer();
  let memory;
  const view = () => new DataView(memory.buffer);
  const imports = {
    env: {
      pqc_random(pointer, length) {
        for (let done = 0; done < length; done += 65536) {
          crypto.getRandomValues(new Uint8Array(memory.buffer, pointer + done, Math.min(65536, length - done)));
        }
      },
    },
    // Minimal WASI for libc start-up; the protocol code never prints or opens files.
    wasi_snapshot_preview1: {
      fd_close: () => 0,
      fd_seek: () => 70,   // ESPIPE
      fd_write: () => 8,   // EBADF
      clock_time_get(_id, _precision, out) {
        view().setBigUint64(out, BigInt(Math.round(performance.now() * 1e6)), true);
        return 0;
      },
    },
  };
  const { instance } = await WebAssembly.instantiate(bytes, imports);
  const lib = instance.exports;
  memory = lib.memory;
  lib._initialize();
  return new Pqc(lib);
}

class Pqc {
  constructor(lib) {
    this.lib = lib;
    // One scratch area for every call: [packet out | plaintext | sizes | input].
    this.scratch = lib.malloc(MAX_PACKET + MAX_MESSAGE + 16 + MAX_PACKET);
    this.out = this.scratch;
    this.plain = this.out + MAX_PACKET;
    this.sizes = this.plain + MAX_MESSAGE;
    this.input = this.sizes + 16;
  }
  bytes(pointer, length) { return new Uint8Array(this.lib.memory.buffer, pointer, length); }
  size(index) { return new DataView(this.lib.memory.buffer).getUint32(this.sizes + 4 * index, true); }
  copyIn(data) {
    if (data.length > MAX_PACKET) throw new RangeError("frame too large");
    this.bytes(this.input, data.length).set(data);
    return this.input;
  }
  wipe() { this.bytes(this.scratch, MAX_PACKET + MAX_MESSAGE + 16 + MAX_PACKET).fill(0); }

  keypair() {
    const p = this.lib.malloc(SECRET_SIZE + PUBLIC_SIZE);
    try {
      if (this.lib.ps_keypair(p, p + SECRET_SIZE) !== 1) throw new Error("FN-DSA key generation failed");
      const both = this.bytes(p, SECRET_SIZE + PUBLIC_SIZE).slice();
      return { secret: both.subarray(0, SECRET_SIZE), public: both.subarray(SECRET_SIZE) };
    } finally {
      this.bytes(p, SECRET_SIZE + PUBLIC_SIZE).fill(0);
      this.lib.free(p);
    }
  }
  channel(server, identity) { return new Channel(this, server, identity); }
}

const clock = () => BigInt(Math.floor(performance.now()));

export class Channel {
  constructor(pqc, server, identity) {
    if (identity.length !== IDENTITY_SIZE) throw new RangeError("identity must be 3139 bytes");
    this.pqc = pqc;
    const lib = pqc.lib, p = lib.malloc(IDENTITY_SIZE);
    pqc.bytes(p, IDENTITY_SIZE).set(identity);
    this.handle = lib.ps_create(server ? 1 : 0, p);  // Channel copies the identity
    pqc.bytes(p, IDENTITY_SIZE).fill(0);
    lib.free(p);
    if (!this.handle) throw new Error("cannot allocate channel");
  }
  packet(ok) {
    const result = ok ? this.pqc.bytes(this.pqc.out, this.pqc.size(0)).slice() : null;
    this.pqc.wipe();
    return result;
  }
  begin() { return this.packet(this.pqc.lib.ps_begin(this.handle, clock(), this.pqc.out, this.pqc.sizes) === 1); }
  retry() { return this.packet(this.pqc.lib.ps_retry(this.handle, clock(), this.pqc.out, this.pqc.sizes) === 1); }
  encrypt(plain) {
    const input = this.pqc.copyIn(plain);
    return this.packet(this.pqc.lib.ps_encrypt(this.handle, input, plain.length, clock(), this.pqc.out, this.pqc.sizes) === 1);
  }
  receive(frame) {
    const { pqc } = this, input = pqc.copyIn(frame);
    const event = pqc.lib.ps_receive(this.handle, input, frame.length, clock(), pqc.out, pqc.sizes,
      pqc.plain, pqc.sizes + 4);
    const reply = pqc.bytes(pqc.out, pqc.size(0)).slice();
    const plain = pqc.bytes(pqc.plain, pqc.size(1)).slice();
    pqc.wipe();
    return { event, reply, plain };
  }
  renewalDue() { return this.pqc.lib.ps_renewal_due(this.handle, clock()) === 1; }
  tick() { this.pqc.lib.ps_tick(this.handle, clock()); }
  reset() { this.pqc.lib.ps_reset(this.handle); }
  status() {
    const active = this.pqc.lib.ps_status(this.handle, this.pqc.out) === 1;
    const id = [...this.pqc.bytes(this.pqc.out, 16)].map((b) => b.toString(16).padStart(2, "0")).join("");
    this.pqc.wipe();
    return { active, id };
  }
  free() {
    if (this.handle) this.pqc.lib.ps_free(this.handle);
    this.handle = 0;
  }
}

export const FRAME_NAMES = { 1: "M1 ClientHello", 2: "M2 ServerHello", 3: "M3 ClientKey", 4: "M4 ServerFinish", 5: "DATA" };
export function frameName(frame) {
  const magic = frame.length >= 5 && frame[0] === 0x4c && frame[1] === 0x4b && frame[2] === 0x33 && frame[3] === 1;
  return magic ? FRAME_NAMES[frame[4]] ?? "?" : "bukan LK3/1";
}
