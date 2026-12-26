#!/usr/bin/env node
// Tests only: speaks just enough of Chromium's debugging protocol to open an
// address and to follow the one link (e1) to https://new.test/.
import http from "node:http";
import { createHash } from "node:crypto";

const arg = (name) => process.argv.find((a) => a.startsWith(`--${name}=`))?.split("=").slice(1).join("=");
const port = Number(arg("remote-debugging-port"));
let sock, at = "about:blank", nextRequest = 1;
const paused = new Map();

function send(msg) {
  const data = Buffer.from(JSON.stringify(msg));
  const head = data.length < 126 ? Buffer.from([0x81, data.length]) : Buffer.from([0x81, 126, data.length >> 8, data.length & 255]);
  sock.write(Buffer.concat([head, data]));
}
const event = (method, params) => send({ method, params, sessionId: "S" });

/// Resolves true once the page is let through and shown, false when refused.
function go(url) {
  const requestId = `r${nextRequest++}`;
  event("Fetch.requestPaused", { requestId, request: { url }, resourceType: "Document", frameId: "F" });
  return new Promise((resolve) => paused.set(requestId, resolve)).then((ok) => {
    if (!ok) return false;
    at = url;
    event("Page.frameNavigated", { frame: { id: "F" } });
    event("Page.loadEventFired", {});
    return true;
  });
}

async function answer({ method, params }) {
  switch (method) {
    case "Target.getTargets": return { targetInfos: [{ targetId: "T", type: "page" }] };
    case "Target.attachToTarget": return { sessionId: "S" };
    case "Page.getFrameTree": return { frameTree: { frame: { id: "F" } } };
    case "Fetch.continueRequest": paused.get(params.requestId)?.(true); return {};
    case "Fetch.failRequest": paused.get(params.requestId)?.(false); return {};
    case "Page.navigate": return (await go(params.url)) ? { frameId: "F" } : { errorText: "net::ERR_ABORTED" };
    case "Runtime.evaluate": {
      const js = params.expression;
      let value = null;
      if (js.includes("const MAX")) value = { title: "Fake", url: at, lines: [], text: "" };
      else if (js.includes("formHasPassword")) value = { tag: "a", type: "", text: "Next", w: 0, h: 0 };
      else if (js.includes(".click()")) go("https://new.test/");
      return { result: { value } };
    }
    default: return {};
  }
}

const server = http.createServer((req, res) => res.end(JSON.stringify({ webSocketDebuggerUrl: `ws://127.0.0.1:${port}/x` })));
server.on("upgrade", (req, s) => {
  sock = s;
  const accept = createHash("sha1").update(req.headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
  s.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
  let buf = Buffer.alloc(0);
  s.on("error", () => process.exit());
  s.on("close", () => process.exit());
  s.on("data", (d) => {
    buf = Buffer.concat([buf, d]);
    for (;;) {
      if (buf.length < 6) return;
      let len = buf[1] & 127, p = 2;
      if (len === 126) { len = buf.readUInt16BE(2); p = 4; } else if (len === 127) { len = Number(buf.readBigUInt64BE(2)); p = 10; }
      if (buf.length < p + 4 + len) return;
      const mask = buf.subarray(p, p + 4);
      const body = Buffer.from(buf.subarray(p + 4, p + 4 + len)).map((b, i) => b ^ mask[i % 4]);
      const op = buf[0] & 15;
      buf = buf.subarray(p + 4 + len);
      if (op !== 1) continue;
      const msg = JSON.parse(body.toString());
      answer(msg).then((result) => send({ id: msg.id, result }));
    }
  });
});
server.listen(port, "127.0.0.1");
