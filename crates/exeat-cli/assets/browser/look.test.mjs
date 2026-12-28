// Watching Kip browse (kip#262), against a real Chromium. Skipped without one:
//   EXEAT_BROWSER=/usr/bin/chromium node --test crates/exeat-cli/assets/browser/look.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const PAGES = {
  "/": `<style>body{margin:0;font:20px sans-serif}</style><div style="height:1500px">Alder Lake</div>
    <button onclick="this.textContent='Added'">Add dates</button><label>Dates <input name="dates"></label>
    <select><option>1 night<option>2 nights</select><a href="/private">Pick a site</a><a href="/hang">Go</a>`,
  "/hours": `<h1>Opening hours</h1><p>Monday 9 to 5. Put it in your cart.</p><a href="https://elsewhere.test/cart">Partner</a>`,
  "/mug": `<h1>Blue mug</h1><script type="application/ld+json">{"@context":"https://schema.org","@type":"Product","name":"Blue mug"}</script>`,
  "/shop": `<a href="/cart">Bag</a>`,
  "/stay": `<input name="checkin">`,
  // One box alone on a row of 100 points, each filled with solid red or shown to be seen.
  "/private": `<style>body{margin:0}input,iframe{position:absolute;left:0;width:300px;height:60px;border:0;background:#f00;color:#f00}</style>
    <input type="password" style="top:0" value="x"><input name="cardnumber" style="top:100px" value="4242">
    <div id="host"></div><iframe title="Secure payment input" src="https://pay.stripe.test/" style="top:300px"></iframe>
    <input name="q" style="top:400px" value="x">
    <script>host.attachShadow({mode:"open"}).innerHTML='<input aria-label="Security code" style="position:absolute;left:0;top:200px;width:300px;height:60px;border:0;background:#f00">'</script>`,
};

test("a person can watch and stop", { skip: !process.env.EXEAT_BROWSER && "needs EXEAT_BROWSER" }, async (t) => {
  let hung = 0;
  const site = http.createServer((req, res) => {
    if (req.url === "/hang") { hung++; return; }
    res.writeHead(200, { "content-type": "text/html" });
    res.end(PAGES[req.url] || "");
  });
  await new Promise((r) => site.listen(0, "127.0.0.1", r));
  const home = mkdtempSync(join(tmpdir(), "kip-look-"));
  const [port, cdp] = [19224, 19223];
  const env = { ...process.env, HOME: home, EXEAT_BROWSER_PORT: String(port), EXEAT_BROWSER_CDP_PORT: String(cdp), EXEAT_BROWSER_NO_SHM: "1" };
  for (const k of ["HTTPS_PROXY", "https_proxy"]) delete env[k];
  env.EXEAT_BROWSER_TEST_ARGS = JSON.stringify(["--host-resolver-rules=MAP * 127.0.0.1"]);
  const server = spawn(process.execPath, [fileURLToPath(new URL("./server.mjs", import.meta.url)), "serve"], { env, stdio: "ignore", detached: true });
  t.after(async () => {
    try { process.kill(-server.pid, "SIGKILL"); } catch { /* already gone */ }
    site.closeAllConnections();
    site.close();
    await new Promise((r) => setTimeout(r, 200));
    rmSync(home, { recursive: true, force: true, maxRetries: 5 });
  });
  const ask = async (b) => (await fetch(`http://127.0.0.1:${port}/`, { method: "POST", body: JSON.stringify(b) })).json();
  for (let i = 0; i < 50; i++) { try { await ask({ cmd: "version" }); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
  const ref = (text, words) => new RegExp(`\\[(e\\d+)\\] ${words}`).exec(text)[1];
  const base = `http://camp.example.test:${site.address().port}`;

  assert.equal((await ask({ cmd: "look" })).ok, false, "nothing to see yet");
  let page = await ask({ cmd: "open", url: `${base}/` });
  assert.deepEqual([page.step.did, page.step.site, page.step.secure], ["open", "camp.example.test", false]);

  page = await ask({ cmd: "click", ref: ref(page.text, 'button "Add dates"') });
  assert.equal(page.step.label, "Add dates");
  let look = await ask({ cmd: "look", size: "card" });
  assert.equal(Buffer.from(look.image, "base64").subarray(8, 12).toString(), "WEBP");
  assert.deepEqual([look.cut.w, look.cut.h, look.page], [640, 280, page.step.page]);
  assert.ok(look.spot.y >= look.cut.y && look.spot.y < look.cut.y + look.cut.h, "the button is in the close-up");
  assert.ok(look.spot.y >= 1500 && Math.abs(look.spot.y - page.step.spot.y) < 2, "both are measured from the top of the page");

  page = await ask({ cmd: "type", ref: ref(page.text, "textbox"), text: "June 3" });
  assert.equal(page.step.label, "Dates");
  assert.ok(!JSON.stringify(page.step).includes("June"), "what was typed isn't in the step");
  page = await ask({ cmd: "select", ref: ref(page.text, "select"), option: "2 nights" });
  assert.deepEqual([page.step.did, page.step.label], ["pick", "2 nights"]);

  const before = page.step.page;
  page = await ask({ cmd: "click", ref: ref(page.text, 'link "Pick a site"') });
  assert.equal(page.step.page, before, "the press was on the page before");
  look = await ask({ cmd: "look", size: "full" });
  assert.ok(look.page > before && !look.spot, "nothing to point at on the new page");
  // Read the picture back in the page: red is what must never show.
  const { webSocketDebuggerUrl } = (await (await fetch(`http://127.0.0.1:${cdp}/json/list`)).json()).find((p) => p.type === "page");
  const ws = new WebSocket(webSocketDebuggerUrl);
  await new Promise((r) => ws.addEventListener("open", r, { once: true }));
  const answer = new Promise((r) => ws.addEventListener("message", (e) => r(JSON.parse(e.data)), { once: true }));
  ws.send(JSON.stringify({ id: 1, method: "Runtime.evaluate", params: { awaitPromise: true, returnByValue: true, expression: `(async () => {
    const b = await createImageBitmap(new Blob([Uint8Array.from(atob("${look.image}"), (c) => c.charCodeAt(0))]));
    const c = new OffscreenCanvas(b.width, b.height).getContext("2d");
    c.drawImage(b, 0, 0);
    return [0, 100, 200, 300, 400].map((y) => { const p = c.getImageData(150, y + 30, 1, 1).data; return p[0] > 200 && p[1] < 60; });
  })()` } }));
  assert.deepEqual((await answer).result.result.value, [false, false, false, false, true], "password, card, code and payment frame are covered; the search box isn't");
  ws.close();

  for (const [path, sells] of [["/hours", undefined], ["/mug", true], ["/shop", true], ["/stay", true]]) {
    page = await ask({ cmd: "open", url: base + path });
    assert.equal(page.step.sells, sells, path);
  }
  look = await ask({ cmd: "look", size: "card" });
  assert.deepEqual([look.cut.w, look.cut.h], [960, 420], "a page just opened shows a bit more");

  page = await ask({ cmd: "open", url: `${base}/` });
  const go = ref(page.text, 'link "Go"');
  const going = ask({ cmd: "click", ref: go });
  while (!hung) await new Promise((r) => setTimeout(r, 50));
  let since = Date.now();
  assert.equal((await ask({ cmd: "look" })).opening, true);
  assert.deepEqual((await ask({ cmd: "stop" })).press, { label: "Go", went: "unsure" });
  await going;
  assert.ok(Date.now() - since < 5000, "neither waited for the slow page");
  assert.match((await ask({ cmd: "click", ref: go })).error, /pressed Stop/);
  assert.equal(hung, 1);
});
