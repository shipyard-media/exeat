// node --test crates/exeat-cli/assets/browser/
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Gate, waitUntil, browsersOwn, siteOf, shouldLoad, refuseClick, refusePress, refuseType, needsYes, wallOf, closeUp, place } from "./server.mjs";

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

test("a spot in a picture meets the same check as a button from the list", () => {
  assert.equal(refusePress({ words: ["Add to cart"] }), null);
  // The words may be on the thing around what was pointed at.
  assert.match(refusePress({ words: ["", "arrow", "Place your order"] }).error, /places an order/);
  assert.equal(refusePress({ words: ["Continue"], signsIn: true }).wall, "sign_in");
  assert.equal(refusePress({ words: [], check: true }).wall, "check");
  assert.match(refusePress({ words: ["Pay"], foreign: true }).error, /order or pays|another site/);
  assert.match(refusePress({ words: [""], foreign: true }).error, /another site/);
  // A button that is only a picture is fine on a map, and not at a checkout.
  assert.equal(refusePress({ words: [] }), null);
  assert.match(refusePress({ words: [" "], paying: true }).error, /takes payments/);
});

test("on a site the person signed in to, only looking around goes without a yes", () => {
  const link = (words, href) => needsYes({ words: [words], href }, "press");
  assert.equal(link("Sites near the lake", "https://camp.test/sites/lake"), false);
  assert.equal(link("Cancel booking", "https://camp.test/b/1"), true);
  assert.equal(link("Yes", "https://camp.test/booking/1/cancel?sure=1"), true);
  assert.equal(link("Go", "javascript:void(0)"), true);
  for (const w of ["Reserve", "Send", "Speichern", "", "Book now", "Continue"]) assert.equal(needsYes({ words: [w] }, "press"), true, w);
  for (const w of ["Show map", "Next month", "Close"]) assert.equal(needsYes({ words: [w] }, "press"), false, w);
  assert.equal(needsYes({ words: ["Show and delete"] }, "press"), true);
  assert.equal(needsYes({ words: ["Dates"], expands: true }, "press"), false);
  assert.equal(needsYes({ words: ["Search"], search: true }, "enter"), false);
  assert.equal(needsYes({ words: ["Message"] }, "enter"), true);
  assert.equal(needsYes({ words: ["Delete"] }, "hover"), false);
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
  const home = mkdtempSync(join(tmpdir(), "kip-fake-"));
  const file = (name) => fileURLToPath(new URL(name, import.meta.url));
  const server = spawn(process.execPath, [file("server.mjs"), "serve"], {
    env: { ...process.env, HTTPS_PROXY: p.url, EXEAT_BROWSER: file("fake-chromium.mjs"), HOME: home },
  });
  const say = (body) => new Promise((resolve, reject) => {
    const req = http.request({ socketPath: `${home}/door`, method: "POST" }, (res) => { let s = ""; res.on("data", (d) => { s += d; }); res.on("end", () => resolve(JSON.parse(s))); });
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
    rmSync(home, { recursive: true, force: true });
  }
});

test("a page that stops Kip is told from one that doesn't", () => {
  const w = (p) => wallOf({ status: 200, title: "", text: "", frames: [], password: false, path: "/", ...p });
  assert.equal(w({ title: "Just a moment..." }), "check");
  assert.equal(w({ text: "Verify you are human by completing the action below." }), "check");
  assert.equal(w({ text: "One more step", frames: ["https://challenges.cloudflare.com/x"] }), "check");
  assert.equal(w({ status: 403, text: "Access Denied" }), "blocked");
  assert.equal(w({ status: 429 }), "blocked");
  assert.equal(w({ password: true, path: "/account/login" }), "sign_in");
  assert.equal(w({ code: true, path: "/step2", text: "Enter the code we sent" }), "sign_in");
  // A long page with a check in its contact form, a page with a sign-in in its
  // header, and a page about signing in are pages like any other.
  assert.equal(w({ text: "word ".repeat(400), frames: ["https://www.google.com/recaptcha/api2/anchor"] }), null);
  assert.equal(w({ password: true, path: "/campsites" }), null);
  assert.equal(w({ path: "/blog/login-tips" }), null);
  assert.equal(w({ status: 404, text: "Not found" }), null);
});

test("a close-up stays on the page and keeps its shape", () => {
  const view = { w: 1280, h: 900 };
  assert.deepEqual(closeUp(view, { x: 600, y: 440, w: 80, h: 20 }), { x: 320, y: 310, w: 640, h: 280 });
  assert.deepEqual(closeUp(view, { x: 0, y: 0, w: 40, h: 20 }), { x: 0, y: 0, w: 640, h: 280 });
  assert.deepEqual(closeUp(view, { x: 1270, y: 890, w: 10, h: 10 }), { x: 640, y: 620, w: 640, h: 280 });
  assert.deepEqual(closeUp(view, null), { x: 160, y: 0, w: 960, h: 420 });
});

test("a step names the site the browser is on", () => {
  assert.deepEqual(place("https://www.shop.test/a?b=1"), { site: "shop.test", secure: true, url: "https://www.shop.test/a?b=1" });
  assert.equal(place("http://shop.test/").secure, false);
  assert.deepEqual(place("about:blank"), {});
  assert.equal(place(`https://shop.test/?${"x".repeat(3000)}`).url, "https://shop.test/");
});
