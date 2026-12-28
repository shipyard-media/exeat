// The agent looks at the page and presses a spot in it (exeat#95), against a
// real Chromium. Skipped without one.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ref, skip, start } from "./real.mjs";

const BIG = "position:absolute;left:0;width:200px;height:60px;margin:0;font:16px sans-serif";
const PAGES = {
  // One thing on each row of 100 points, at x 0 to 200.
  "/": `<style>body{margin:0;height:3000px}</style>
    <canvas id="map" style="${BIG};top:0;background:#cde"></canvas>
    <div id="host"></div><p id="out" style="position:absolute;left:400px;top:0">none</p>
    <div style="${BIG};top:200px;cursor:pointer" onclick="hit('tile')"><img alt="Blue mug" style="width:60px;height:60px"></div>
    <button style="${BIG};top:300px" aria-label="Menu" aria-expanded="false" onmouseover="hit('over')">=</button>
    <a style="${BIG};top:400px" target="_blank" href="/next">Next page</a>
    <script>
      const hit = (s) => { out.textContent += " " + s; };
      map.onclick = (e) => hit("map@" + e.offsetX + "," + e.offsetY);
      host.attachShadow({ mode: "closed" }).innerHTML = '<div style="${BIG};top:100px;cursor:pointer"><span>Place your <b>order</b></span></div>';
      host.shadowRoot ?? hit("closed");
    </script>`,
  "/next": "<h1>Next</h1>",
  "/checkout": `<style>body{margin:0}</style>
    <div style="${BIG};top:0;background:green" onclick="document.title='PAID'"></div>
    <iframe style="${BIG};top:100px;border:0" src="/inner"></iframe>
    <iframe style="${BIG};top:200px;border:0" src="http://elsewhere.test:PORT/inner"></iframe>
    <form action="/pay" onsubmit="document.title='PAID'"><input name="zip" style="${BIG};top:300px"><button style="${BIG};top:400px">Pay now</button></form>
    <input name="cardnumber" value="4242" style="${BIG};top:500px;background:#f00;color:#f00;border:0">`,
  "/inner": `<body style="margin:0"><button style="width:200px;height:60px" onclick="top.document.title='PAID'">Buy now</button>`,
  "/login": `<style>body{margin:0}</style><form action="/in"><input type="password" style="${BIG};top:0" value="x">
    <div onclick="this.closest('form').submit()" style="${BIG};top:100px">Go on</div><input name="user" style="${BIG};top:200px"><button style="${BIG};top:300px">Go</button></form>`,
  "/check": `<title>Just a moment...</title><p>Checking</p><button onclick="document.title='WORKED IT'">Tick</button>`,
  "/long": `<header>Top of site ${"menu ".repeat(120)}</header><main>${Array.from({ length: 700 }, (_, i) => `<p>Row ${i} has some words in it to read.</p><button>B${i}</button>`).join("")}</main>`,
  "/frames": `<my-box></my-box><iframe srcdoc="<button onclick=&quot;parent.document.title='inner'&quot;>In a frame</button>"></iframe>
    <script>customElements.define("my-box", class extends HTMLElement { connectedCallback() { this.attachShadow({ mode: "open" }).innerHTML = '<button onclick="document.title=\\'shadow\\'">In a box</button>'; } })</script>`,
  "/sure": `<button onclick="document.title = confirm('Take it out of the cart?') ? 'yes' : 'no'">Remove</button><dialog open>Cookies here</dialog><main>Words</main>`,
  "/keys": `<div tabindex="0" id="d" onkeydown="document.title += event.key">x</div><script>d.focus()</script>`,
};

test("the agent sees the page and presses spots in it", { skip }, async (t) => {
  const site = await start(t, { ...PAGES, "/checkout": () => PAGES["/checkout"].replace("PORT", new URL(site.url("x")).port) });
  const { ask, colors, url } = site;
  const at = (x, y, more) => ask({ cmd: "click_at", x, y, ...more });

  await ask({ cmd: "open", url: url("shop.test") });
  const see = await ask({ cmd: "see" });
  assert.equal(see.type, "image/jpeg");
  assert.equal(Buffer.from(see.image, "base64").subarray(0, 2).toString("hex"), "ffd8");
  assert.match(see.text, /1280 wide and \d+ high/);
  assert.equal(see.step.did, "look");
  assert.ok(!see.text.includes("Next page"), "the picture comes without the page's text a second time");

  // The map has no name and no ref; the spot lands where it was pointed at.
  let page = await at(120, 30);
  assert.match(page.text, /map@120,30/);
  assert.equal(page.step.did, "press");
  assert.match((await at(150, 230)).text, /tile/);
  // A closed box in the page hides its words from the list, not from this.
  const no = await at(30, 130);
  assert.match(no.error, /places an order/);
  page = await at(20, 330, { hover: true });
  assert.match(page.text, /over/);
  assert.equal(page.step.did, "look");
  await ask({ cmd: "scroll" });
  assert.match((await at(5000, 10)).error, /outside the picture/);
  await ask({ cmd: "scroll", direction: "up" });
  assert.match((await at(20, 420)).text, /Address: .*\/next/);

  await ask({ cmd: "open", url: url("shop.test", "/checkout") });
  assert.match((await at(30, 30)).error, /takes payments/);
  assert.match((await at(30, 130)).error, /places an order/, "in a frame of the page's own site");
  assert.match((await at(30, 230)).error, /another site/);
  assert.match((await at(30, 430)).error, /places an order/);
  page = await ask({ cmd: "read" });
  const zip = ref(page.text, 'textbox "zip"');
  assert.match((await ask({ cmd: "type", ref: zip, text: "92648", enter: true })).error, /places an order/, "Enter presses the form's button");
  await at(30, 330);
  assert.match((await ask({ cmd: "key", key: "Enter" })).error, /places an order/);
  page = await ask({ cmd: "read" });
  assert.match(page.text, /^Page: \(no title\)/);
  assert.ok(!page.text.includes("4242"));
  const dark = await ask({ cmd: "see" });
  const file = await ask({ cmd: "screenshot" });
  assert.equal(Buffer.from(file.image, "base64").subarray(1, 4).toString(), "PNG");
  for (const { image } of [dark, file]) {
    const { size, at: [[r, g]] } = await colors(image, [[100, 530]]);
    assert.equal(size[0], 1280);
    assert.ok(r < 200 && g > 100, "the card box is gray");
  }

  await ask({ cmd: "open", url: url("shop.test", "/login") });
  for (const y of [130, 330]) {
    const left = await at(30, y);
    assert.match(left.error, /signs in/);
    assert.equal(left.step.wall, "sign_in");
  }
  await at(30, 230);
  assert.match((await ask({ cmd: "key", key: "Enter" })).error, /signs in/);

  await ask({ cmd: "open", url: url("shop.test", "/check") });
  assert.match((await at(20, 60)).error, /check for a person/);
  page = await ask({ cmd: "read" });
  assert.match((await ask({ cmd: "click", ref: ref(page.text, 'button "Tick"') })).error, /check for a person/);
});

test("a long page is read to its end, and boxes and frames are seen into", { skip }, async (t) => {
  const { ask, url } = await start(t, PAGES);
  let page = await ask({ cmd: "open", url: url("long.test", "/long") });
  const parts = Number(/part 1 of (\d+)/.exec(page.text)[1]);
  assert.ok(parts >= 3);
  const first = ref(page.text, 'button "B0"');
  const seen = new Set();
  for (let part = 1; part <= parts; part++) {
    ({ text: page } = await ask({ cmd: "read", part }));
    for (const [, n] of page.matchAll(/Row (\d+) has/g)) seen.add(Number(n));
    for (const [, n] of page.matchAll(/button "B(\d+)"/g)) seen.add(1000 + Number(n));
  }
  // A row may be cut between two parts, never lost.
  assert.ok([...Array(700).keys()].filter((n) => !seen.has(n)).length < parts && [...Array(700).keys()].every((n) => seen.has(1000 + n)));
  assert.match(page, /menus and footer have more/);
  assert.equal((await ask({ cmd: "click", ref: first })).ok, true, "a ref from the first part still works after the last");
  assert.match((await ask({ cmd: "read", whole: true })).text, /Top of site/);

  page = await ask({ cmd: "open", url: url("long.test", "/frames") });
  page = await ask({ cmd: "click", ref: ref(page.text, 'button "In a box"') });
  assert.match(page.text, /Page: shadow/);
  page = await ask({ cmd: "click", ref: ref(page.text, 'button "In a frame"') });
  assert.match(page.text, /Page: inner/);

  page = await ask({ cmd: "open", url: url("long.test", "/sure") });
  assert.match(page.text, /In a box on top of the page:\]\nCookies here/);
  page = await ask({ cmd: "click", ref: ref(page.text, 'button "Remove"') });
  assert.match(page.text, /Page: yes/);
  assert.match(page.text, /showed a box that said "Take it out of the cart\?"\. It was answered with OK/);

  await ask({ cmd: "open", url: url("long.test", "/keys") });
  await ask({ cmd: "key", key: "ArrowRight" });
  page = await ask({ cmd: "key", key: "Escape" });
  assert.match(page.text, /Page: ArrowRightEscape/);
  assert.match((await ask({ cmd: "key", key: "a" })).error, /must be one of/);
});
