// Watching Kip browse (kip#262), against a real Chromium. Skipped without one.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ref, skip, sleep, start } from "./real.mjs";

const PAGES = {
  "/": `<style>body{margin:0;font:20px sans-serif}</style><div style="height:1500px">Alder Lake</div>
    <button onclick="this.textContent='Added'">Add dates</button><label>Dates <input name="dates"></label>
    <select><option>1 night<option>2 nights</select><a href="/private">Pick a site</a><a href="/hang">Go</a>`,
  "/hang": () => undefined,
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

test("a person can watch and stop", { skip }, async (t) => {
  const { ask, asked, colors, url } = await start(t, PAGES);
  const base = url("camp.example.test").replace(/\/$/, "");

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
  // Red is what must never show.
  const { at } = await colors(look.image, [0, 100, 200, 300, 400].map((y) => [150, y + 30]));
  assert.deepEqual(at.map(([r, g]) => r > 200 && g < 60), [false, false, false, false, true], "password, card, code and payment frame are covered; the search box isn't");

  for (const [path, sells] of [["/hours", undefined], ["/mug", true], ["/shop", true], ["/stay", true]]) {
    page = await ask({ cmd: "open", url: base + path });
    assert.equal(page.step.sells, sells, path);
  }
  look = await ask({ cmd: "look", size: "card" });
  assert.deepEqual([look.cut.w, look.cut.h], [960, 420], "a page just opened shows a bit more");

  page = await ask({ cmd: "open", url: `${base}/` });
  const go = ref(page.text, 'link "Go"');
  const going = ask({ cmd: "click", ref: go });
  while (!asked.includes("GET /hang")) await sleep(50);
  let since = Date.now();
  assert.equal((await ask({ cmd: "look" })).opening, true);
  assert.deepEqual((await ask({ cmd: "stop" })).press, { label: "Go", went: "unsure" });
  await going;
  assert.ok(Date.now() - since < 5000, "neither waited for the slow page");
  assert.match((await ask({ cmd: "click", ref: go })).error, /pressed Stop/);
  assert.equal(asked.filter((a) => a === "GET /hang").length, 1);
});
