// node --test tests/dashboard_pqc.test.mjs   (after: python tools/pqc_build.py)
// The dashboard runs the same LK3/1 Channel as the ESP32s, compiled to WebAssembly.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { loadPqc, Event, frameName, SECRET_SIZE, PUBLIC_SIZE, IDENTITY_SIZE } from "../dashboard/pqc.js";

const pqc = await loadPqc(await readFile(new URL("../dashboard/pqc.wasm", import.meta.url)));
const encoder = new TextEncoder(), decoder = new TextDecoder();

function identity(own, peer) {
  const id = new Uint8Array(IDENTITY_SIZE);
  id.set(own.secret, 0);
  id.set(own.public, SECRET_SIZE);
  id.set(peer.public, SECRET_SIZE + PUBLIC_SIZE);
  return id;
}

function handshake(client, server) {
  const m1 = client.begin();
  const m2 = server.receive(m1);
  assert.equal(m2.event, Event.Send);
  const m3 = client.receive(m2.reply);
  assert.equal(m3.event, Event.Send);
  const m4 = server.receive(m3.reply);
  assert.equal(m4.event, Event.Established);
  assert.equal(client.receive(m4.reply).event, Event.Established);
  return [m1, m2.reply, m3.reply, m4.reply];
}

const station = pqc.keypair(), dashboard = pqc.keypair(), attacker = pqc.keypair();

test("mutually authenticated handshake and encrypted data in both directions", () => {
  const server = pqc.channel(true, identity(station, dashboard));
  const client = pqc.channel(false, identity(dashboard, station));
  const frames = handshake(client, server);
  assert.deepEqual(frames.map((f) => [frameName(f), f.length]),
    [["M1 ClientHello", 69], ["M2 ServerHello", 1519], ["M3 ClientKey", 1455], ["M4 ServerFinish", 37]]);
  assert.equal(client.status().id, server.status().id);

  const telemetry = encoder.encode('{"t":"tel","bed":"01","ml":432.5}');
  const sealed = server.encrypt(telemetry);
  assert.equal(sealed.length, 207);
  assert.equal(decoder.decode(sealed).includes("432.5"), false, "ciphertext must not leak plaintext");
  const opened = client.receive(sealed);
  assert.equal(opened.event, Event.Plaintext);
  assert.equal(decoder.decode(opened.plain), '{"t":"tel","bed":"01","ml":432.5}');

  assert.equal(client.receive(sealed).event, Event.Rejected, "replay rejected");
  const tampered = server.encrypt(telemetry);
  tampered[40] ^= 1;
  assert.equal(client.receive(tampered).event, Event.Rejected, "modified ciphertext rejected");
  const reply = client.encrypt(encoder.encode("ok"));
  assert.equal(decoder.decode(server.receive(reply).plain), "ok");
  server.free(); client.free();
});

test("a key that is not pinned cannot complete the handshake", () => {
  const server = pqc.channel(true, identity(station, dashboard));
  const impostor = pqc.channel(false, identity(attacker, station));
  // The binding hash in M1 already names the pinned pair; the server drops it.
  assert.equal(server.receive(impostor.begin()).event, Event.Rejected);
  // A fake station cannot sign M2 for the real dashboard.
  const fakeStation = pqc.channel(true, identity(attacker, dashboard));
  const client = pqc.channel(false, identity(dashboard, station));
  const m1 = client.begin();
  const m2 = fakeStation.receive(m1);
  assert.equal(m2.event, Event.Rejected, "binding mismatch: fake station refuses foreign pin pair");
  assert.equal(client.status().active, false);
  for (const c of [server, impostor, fakeStation, client]) c.free();
});
