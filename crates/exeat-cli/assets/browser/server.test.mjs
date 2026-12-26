// node --test crates/exeat-cli/assets/browser/
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { Gate, waitUntil, browsersOwn, siteOf, shouldLoad, refuseClick, refuseType } from "./server.mjs";

test("site names match exeat's", () => {
  assert.equal(siteOf("www.linkedin.com"), "linkedin.com");
  assert.equal(siteOf("news.bbc.co.uk"), "bbc.co.uk");
  assert.equal(siteOf("x.todd.github.io"), "todd.github.io");
  assert.equal(siteOf("shop.myshopify.com"), "shop.myshopify.com");
  assert.equal(siteOf("127.0.0.1"), null);
  assert.equal(siteOf("localhost"), null);
  assert.equal(siteOf("-x.com"), null);
});

const base = { mainFrame: "F", pageSites: new Set(["shop.com"]), allowed: new Set(["allowed.com"]), alsoLoad: new Set(["cdn.net"]) };

test("the page itself always loads; other sites' files only when allowed", () => {
  assert.equal(shouldLoad({ ...base, url: "https://elsewhere.com/", resourceType: "Document", frameId: "F" }), true);
  assert.equal(shouldLoad({ ...base, url: "https://img.shop.com/a.png", resourceType: "Image", frameId: "F" }), true);
  assert.equal(shouldLoad({ ...base, url: "https://allowed.com/x.js", resourceType: "Script", frameId: "F" }), true);
  assert.equal(shouldLoad({ ...base, url: "https://a.cdn.net/x.css", resourceType: "Stylesheet", frameId: "F" }), true);
  assert.equal(shouldLoad({ ...base, url: "https://tracker.io/t.js", resourceType: "Script", frameId: "F" }), false);
  // An iframe from another site is a file of the page, not the page.
  assert.equal(shouldLoad({ ...base, url: "https://ads.io/frame", resourceType: "Document", frameId: "G" }), false);
  assert.equal(shouldLoad({ ...base, url: "https://10.0.0.1/x", resourceType: "XHR", frameId: "F" }), false);
  assert.equal(shouldLoad({ ...base, url: "data:image/png;base64,xx", resourceType: "Image", frameId: "F" }), true);
});

test("buttons that order or pay are the person's", () => {
  for (const t of ["Place order", "Place your order", "Buy now", "Pay now", "Complete purchase", "Submit order", "Confirm and pay", "Subscribe", "Start your free trial", "Checkout with PayPal", "Buy it now", "Pay $42.10"]) {
    assert.ok(refuseClick(t), t);
  }
  for (const t of ["Add to cart", "Checkout", "Proceed to checkout", "View cart", "Search", "Size M", "Paypal info", "Payment options"]) {
    assert.equal(refuseClick(t), null, t);
  }
});

test("passwords and card details are never typed", () => {
  assert.ok(refuseType({ type: "password" }));
  assert.ok(refuseType({ type: "text", autocomplete: "cc-number" }));
  assert.ok(refuseType({ type: "text", autocomplete: "one-time-code" }));
  assert.ok(refuseType({ type: "tel", name: "cardNumber" }));
  assert.ok(refuseType({ type: "text", label: "Security code (CVV)" }));
  assert.equal(refuseType({ type: "search", name: "q", label: "Search" }), null);
  assert.equal(refuseType({ type: "text", name: "zip", label: "ZIP code" }), null);
  assert.equal(refuseType({ type: "email", autocomplete: "email" }), null);
});

/// Stands in for exeat's proxy: `open.test` is allowed, `new.test` is asked
/// about unless the request says not to, and `no.test` was refused.
async function proxy(asked) {
  const seen = [];
  const answer = (host, quiet) => {
    if (host.startsWith("open.test")) return null;
    if (host.startsWith("no.test")) return "denied";
    if (quiet) return "left-out";
    asked.push(host);
    return new Promise((r) => { asked.answer = r; });
  };
  const server = http.createServer(async (req, res) => {
    seen.push([req.url, req.headers["x-site-ask"]]);
    const no = await answer(new URL(req.url).hostname, req.headers["x-site-ask"] === "no");
    if (no) { res.writeHead(403, { "x-site-refusal": no }); res.end("no"); return; }
    res.end("page over http");
  });
  server.on("connect", async (req, sock) => {
    sock.on("error", () => {});
    seen.push([req.url, req.headers["x-site-ask"]]);
    const no = await answer(req.url, req.headers["x-site-ask"] === "no");
    if (no) { sock.end(`HTTP/1.1 403 Forbidden\r\nX-Site-Refusal: ${no}\r\n\r\n`); return; }
    sock.write("HTTP/1.1 200 Connection Established\r\n\r\nhello");
    sock.on("data", (d) => sock.write(`echo ${d}`));
    sock.on("end", () => sock.end());
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return { url: `http://127.0.0.1:${server.address().port}`, seen, close: () => { server.closeAllConnections(); server.close(); } };
}

function through(port, target, say) {
  return new Promise((resolve) => {
    const sock = net.connect(port, "127.0.0.1");
    let got = "";
    sock.on("data", (d) => {
      got += d;
      if (say && got.includes("hello")) { sock.write(say); say = null; }
      if (got.includes("echo")) sock.end();
    });
    sock.on("close", () => resolve(got));
    sock.on("error", () => {});
    sock.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n\r\n`);
  });
}

test("nothing Chromium sends by itself is ever asked about", async () => {
  const asked = [];
  const p = await proxy(asked);
  const left = [];
  const gate = new Gate(p.url, (h) => left.push(h));
  const port = await gate.listen();
  assert.match(await through(port, "fonts.new.test:443"), /^HTTP\/1.1 403[^]*left-out/);
  assert.match(await through(port, "open.test:443", "hi"), /200[^]*helloecho hi/);
  const plain = await new Promise((r) => http.get({ host: "127.0.0.1", port, path: "http://new.test/x", headers: { host: "new.test" } }, (res) => { res.resume(); r(res.statusCode); }));
  assert.equal(plain, 403);
  assert.deepEqual(asked, []);
  assert.deepEqual(left, ["fonts.new.test", "new.test"]);
  assert.ok(p.seen.every(([, quiet]) => quiet === "no"));
  gate.server.close(); p.close();
});

test("the page itself is asked about once, and waits for the answer", async () => {
  const asked = [];
  const p = await proxy(asked);
  const gate = new Gate(p.url);
  const port = await gate.listen();
  let done = false;
  const permit = gate.permit("new.test:443").then((v) => { done = true; return v; });
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(done, false);
  asked.answer(null);
  assert.equal(await permit, null);
  // Chromium's first connection takes the one the answer opened.
  assert.match(await through(port, "new.test:443", "hi"), /200[^]*helloecho hi/);
  assert.deepEqual(asked.slice(), ["new.test:443"]);
  assert.equal(p.seen.length, 1);
  assert.equal(await gate.permit("no.test:443"), "denied");
  gate.server.close(); p.close();
});

test("the browser's own addresses aren't reported as the page's", () => {
  for (const h of ["accounts.google.com", "clients2.google.com", "update.googleapis.com", "content-autofill.googleapis.com", "r1.sn-x.gvt1.com"]) assert.ok(browsersOwn(h), h);
  for (const h of ["www.google.com", "fonts.googleapis.com", "maps.googleapis.com", "shop.test"]) assert.ok(!browsersOwn(h), h);
});

test("a step doesn't end while the person is being asked", async () => {
  const st = { asking: 1, refused: null };
  let ended = false;
  const wait = waitUntil(() => false, 200, st).then(() => { ended = true; });
  await new Promise((r) => setTimeout(r, 700));
  assert.equal(ended, false);
  st.asking = 0;
  await wait;
  // Said no: it ends at once.
  await waitUntil(() => false, 60_000, { asking: 0, refused: { host: "new.test", kind: "denied" } });
});

test("opening a page and following a link wait for the person, and a no is told apart", async () => {
  const asked = [];
  const p = await proxy(asked);
  const free = () => new Promise((r) => { const s = net.createServer().listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => r(port)); }); });
  const [port, cdp] = [await free(), await free()];
  const file = (name) => fileURLToPath(new URL(name, import.meta.url));
  const server = spawn(process.execPath, [file("server.mjs"), "serve"], {
    env: { ...process.env, HTTPS_PROXY: p.url, EXEAT_BROWSER: file("fake-chromium.mjs"), EXEAT_BROWSER_PORT: port, EXEAT_BROWSER_CDP_PORT: cdp },
  });
  const say = (body) => new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method: "POST" }, (res) => { let s = ""; res.on("data", (d) => { s += d; }); res.on("end", () => resolve(JSON.parse(s))); });
    req.on("error", reject);
    req.end(JSON.stringify(body));
  });
  try {
    for (let i = 0; ; i++) {
      try { await say({ cmd: "version" }); break; } catch (err) { if (i > 50) throw err; await new Promise((r) => setTimeout(r, 100)); }
    }
    const open = await say({ cmd: "open", url: "https://open.test/" });
    assert.match(open.text, /Address: https:\/\/open.test\//);
    const no = await say({ cmd: "open", url: "https://no.test/" });
    assert.deepEqual([no.ok, no.refusal, no.host], [false, "denied", "no.test"]);

    // The link leads to a new site: the step is still going three seconds later.
    let over = false;
    const click = say({ cmd: "click", ref: "e1" }).then((v) => { over = true; return v; });
    await new Promise((r) => setTimeout(r, 3000));
    assert.equal(over, false);
    assert.deepEqual(asked.slice(), ["new.test:443"]);
    asked.answer("denied");
    const refused = await click;
    assert.deepEqual([refused.blocked, refused.refusal, refused.host], [true, "denied", "new.test"]);
    // Still on the page it was on.
    assert.match((await say({ cmd: "read" })).text, /https:\/\/open.test\//);

    const again = say({ cmd: "click", ref: "e1" });
    await new Promise((r) => setTimeout(r, 1500));
    asked.answer(null);
    assert.match((await again).text, /Address: https:\/\/new.test\//);
  } finally {
    server.kill();
    p.close();
  }
});
