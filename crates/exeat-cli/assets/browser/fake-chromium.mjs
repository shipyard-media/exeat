#!/usr/bin/env node
// Tests only: speaks just enough of Chromium's debugging protocol, over its
// pipe, to open an address and to follow the one link (e1) to https://new.test/.
import { createReadStream, createWriteStream } from "node:fs";

const input = createReadStream(null, { fd: 3 });
const output = createWriteStream(null, { fd: 4 });
let at = "about:blank", nextRequest = 1;
const paused = new Map();

const send = (msg) => output.write(JSON.stringify(msg) + "\0");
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
      if (js.startsWith("kip.snapshot(")) value = { title: "Fake", url: at, lines: [], text: "", part: 1, parts: 1 };
      else if (js.includes("kip.info(")) value = { tag: "a", type: "", words: ["Next"], called: "Next", href: "https://new.test/", w: 0, h: 0 };
      else if (js.includes("?.click()")) go("https://new.test/");
      return { result: { value } };
    }
    default: return {};
  }
}

let buf = "";
input.on("data", (d) => {
  buf += d;
  for (let i; (i = buf.indexOf("\0")) >= 0;) {
    const msg = JSON.parse(buf.slice(0, i));
    buf = buf.slice(i + 1);
    answer(msg).then((result) => send({ id: msg.id, result }));
  }
});
input.on("close", () => process.exit());
