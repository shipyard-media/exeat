// The person does one step on the page and gives it back (kip#293), against a
// real Chromium. Skipped without one.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ref, skip, sleep, start } from "./real.mjs";

const BIG = "position:absolute;left:0;width:300px;height:50px;margin:0;box-sizing:border-box;border:0;font:16px sans-serif";
const SECRET = "correct horse 9";
const PAGES = {
  "/login": `<style>body{margin:0}</style><title>Sign in</title><form action="/in" method="post">
    <input name="email" type="email" style="${BIG};top:0"><input name="pw" id="pw" type="password" style="${BIG};top:100px">
    <select name="where" style="${BIG};top:200px"><option>Home</option><option>Work</option></select>
    <button type="button" onclick="pw.type='text'" style="${BIG};top:300px">Show</button><button style="${BIG};top:400px">Sign in</button></form>
    <p style="position:absolute;top:500px" id="wide"></p><script>wide.textContent = innerWidth + "x" + devicePixelRatio + " passkey " + typeof PublicKeyCredential</script>`,
  "/in": (req, body) => `<title>Welcome</title><p>Hello ${decodeURIComponent(new URLSearchParams(body).get("email"))}, your password is ${new URLSearchParams(body).get("pw")}</p>
    <a href="/login2">Again</a><a href="/list">See sites</a><button onclick="document.title='RESERVED'">Reserve</button><button onclick="document.title='MAP'">Show map</button>
    <form action="/msg"><input name="message"><button>Send</button></form>`,
  "/login2": `<style>body{margin:0}</style><input id="pw" type="password" style="${BIG};top:0;background:#f00;color:#f00"><input id="z" style="${BIG};top:100px;background:#f00">`,
  "/list": `<title>List</title><h1>List</h1><a href="/plain" target="_blank" style="${BIG};top:100px">Hours</a>`, "/msg": "<h1>Sent</h1>", "/plain": "<h1>Hours</h1>",
  "/check": `<title>Just a moment...</title><style>body{margin:0}</style><div id="b" style="${BIG};top:0;background:#ccc">Press and hold</div>
    <script src="http://js.hcaptcha.com:PORT/api.js"></script><script>let t; b.onmousedown = () => { t = Date.now(); }; b.onmouseup = () => { if (Date.now() - t > 700) location = "/list"; };</script>`,
  "/api.js": "document.title += ' loaded'",
};

test("the person signs in themselves and Kip carries on", { skip }, async (t) => {
  const { ask, asked, device, colors, url } = await start(t, PAGES);
  await ask({ cmd: "open", url: url("camp.test", "/plain") });
  assert.match((await ask({ cmd: "need" })).error, /no sign-in and no check/);
  let page = await ask({ cmd: "open", url: url("camp.test", "/login") });
  const need = await ask({ cmd: "need" });
  assert.deepEqual([need.kind, need.site, need.loads], ["sign_in", "camp.test", []]);

  const { hold } = await ask({ cmd: "hold", kind: need.kind });
  const button = ref(page.text, 'button "Show"');
  for (const cmd of [{ cmd: "click", ref: button }, { cmd: "read" }, { cmd: "see" }, { cmd: "click_at", x: 5, y: 5 }, { cmd: "key", key: "Enter" }, { cmd: "look" }, { cmd: "screenshot" }, { cmd: "handoff" }]) {
    const no = await ask(cmd);
    assert.deepEqual([no.ok, no.held], [false, true], cmd.cmd);
    assert.ok(!no.image && !no.text);
  }
  const stranger = device({ hold: "guess" });
  await stranger.until((m) => m.ended === "gone");

  const phone = device({ hold, size: { w: 393, h: 600, scale: 2 } });
  const frame = await phone.until((m) => m.frame && m.w === 393);
  assert.equal(Buffer.from(frame.frame, "base64").subarray(0, 2).toString("hex"), "ffd8");
  assert.equal((await phone.until((m) => m.page)).page.site, "camp.test");
  await phone.until((m) => m.tick);

  phone.send({ tap: { x: 40, y: 20 } });
  assert.equal((await phone.until((m) => m.page?.focus)).page.focus.kind, "email");
  phone.send({ type: { text: "ada@camp.test", site: "other.test" } });
  await phone.until((m) => m.refused === "site");
  phone.send({ type: { text: "ada@camp.test", site: "camp.test" } });
  await phone.until((m) => m.typed);
  phone.send({ tap: { x: 40, y: 120 } });
  await phone.until((m) => m.page?.focus?.kind === "password");
  phone.send({ type: { text: "wrong first", site: "camp.test" } });
  phone.send({ type: { text: SECRET, site: "camp.test" } });
  phone.send({ tap: { x: 40, y: 320 } });
  phone.send({ tap: { x: 40, y: 220 } });
  const list = await phone.until((m) => m.page?.focus?.kind === "select");
  assert.deepEqual(list.page.focus.options, ["Home", "Work"]);
  phone.send({ pick: 1 });

  // Handed back with the form still filled in, and the password shown.
  await sleep(300);
  await ask({ cmd: "release", how: "back" });
  await phone.until((m) => m.ended === "back");
  assert.deepEqual(await ask({ cmd: "wait", ms: 10 }), { ok: true, held: false, how: "back", kind: "sign_in" });
  page = await ask({ cmd: "read" });
  assert.equal(page.text.match(/\(filled in\)/g).length, 2);
  assert.ok(!page.text.includes(SECRET) && !page.text.includes("ada@"));
  assert.match(page.text, /1280x1 passkey undefined|393x2 passkey undefined/);

  // Again, up to the end.
  const again = await ask({ cmd: "hold", kind: "sign_in" });
  const mac = device({ hold: again.hold, size: { w: 900, h: 700 } });
  await mac.until((m) => m.frame);
  mac.send({ tap: { x: 40, y: 120 } });
  await mac.until((m) => m.page?.focus?.kind === "password" || m.page?.focus?.kind === "text");
  mac.send({ type: { text: SECRET, site: "camp.test", enter: true } });
  for (let i = 0; i < 60 && !asked.some((a) => a.startsWith("POST /in")); i++) await sleep(50);
  const sent = asked.find((a) => a.startsWith("POST /in"));
  assert.match(sent, /email=ada%40camp.test&pw=correct\+horse\+9&where=Work/);
  await sleep(300);
  await ask({ cmd: "release", how: "back" });
  page = await ask({ cmd: "read" });
  assert.match(page.text, /Hello •••, your password is •••/);
  assert.ok(!JSON.stringify(page).includes(SECRET));

  // What acts in their name waits for a yes to exactly that press.
  const reserve = ref(page.text, 'button "Reserve"');
  const no = await ask({ cmd: "click", ref: reserve });
  assert.deepEqual([no.ok, no.ask.label, no.ask.site], [false, "Reserve", "camp.test"]);
  assert.equal((await ask({ cmd: "click", ref: ref(page.text, 'button "Send"'), yes: no.ask.id })).ok, false, "a yes is for one press");
  const { ask: second } = await ask({ cmd: "click", ref: reserve });
  assert.match((await ask({ cmd: "click", ref: reserve, yes: second.id })).text, /Page: RESERVED/);
  assert.equal((await ask({ cmd: "click", ref: reserve, yes: second.id })).ok, false, "and for one time");
  assert.equal((await ask({ cmd: "type", ref: ref(page.text, 'textbox "message"'), text: "hi", enter: true })).ask.label, "Send");
  assert.equal((await ask({ cmd: "click", ref: ref(page.text, 'button "Show map"') })).ok, true);
  assert.ok((await ask({ cmd: "open", url: url("camp.test", "/booking/cancel") })).ask);
  assert.deepEqual((await ask({ cmd: "handoff" })).cookies, []);

  // A box they filled is gray in a picture, also once it isn't a password box.
  await ask({ cmd: "open", url: url("camp.test", "/login2") });
  const third = await ask({ cmd: "hold", kind: "sign_in" });
  const pad = device({ hold: third.hold, size: { w: 900, h: 700 } });
  await pad.until((m) => m.frame);
  pad.send({ tap: { x: 40, y: 20 } });
  await pad.until((m) => m.page?.focus);
  pad.send({ type: { text: "12", site: "camp.test" } });
  await pad.until((m) => m.typed);
  await ask({ cmd: "release", how: "cancel" });
  assert.equal((await ask({ cmd: "wait", ms: 10 })).how, "cancel");
  const { at } = await colors((await ask({ cmd: "see" })).image, [[250, 25], [250, 125]]);
  assert.deepEqual(at.map(([r, g]) => r > 200 && g < 60), [false, true]);
});

test("a check for a person is theirs, and an empty chair isn't Kip's turn", { skip }, async (t) => {
  let port = "";
  const site = await start(t, { ...PAGES, "/check": () => PAGES["/check"].replace("PORT", port) }, { EXEAT_BROWSER_AWAY_MS: "900" });
  const { ask, device, url } = site;
  port = new URL(url("x")).port;
  let page = await ask({ cmd: "open", url: url("walled.test", "/check") });
  assert.equal(page.step.wall, "check");
  const need = await ask({ cmd: "need" });
  assert.deepEqual([need.kind, need.loads], ["check", ["hcaptcha.com"]]);
  let { hold } = await ask({ cmd: "hold", kind: "check", loads: need.loads });

  // Nobody came: the page is nobody's until they answer again.
  await sleep(1300);
  assert.deepEqual(await ask({ cmd: "wait", ms: 1000 }), { ok: true, held: true, away: true });
  assert.equal((await ask({ cmd: "read" })).held, true);
  await device({ hold }).until((m) => m.ended === "gone");

  ({ hold } = await ask({ cmd: "hold", kind: "check", loads: need.loads }));
  const phone = device({ hold, size: { w: 393, h: 600 } });
  await phone.until((m) => m.frame);
  const mac = device({ hold, size: { w: 800, h: 600 } });
  await phone.until((m) => m.ended === "elsewhere");
  await mac.until((m) => m.page?.wall === "check");
  mac.send({ down: { x: 50, y: 20 } });
  await sleep(900);
  mac.send({ move: { x: 52, y: 20 }, held: true });
  mac.send({ up: { x: 52, y: 20 } });
  await mac.until((m) => m.page && m.page.wall !== "check" && !m.page.loading);
  const waiting = ask({ cmd: "wait", ms: 20_000 });
  await ask({ cmd: "release", how: "back" });
  assert.equal((await waiting).how, "back", "waiting ends the moment they give it back");
  page = await ask({ cmd: "read" });
  assert.match(page.text, /List/);

  // It asks again all the same: some sites refuse whoever presses.
  await ask({ cmd: "open", url: url("walled.test", "/check") });
  const still = await ask({ cmd: "need" });
  assert.deepEqual([still.ok, still.still], [false, true]);

  // Stop takes it from both.
  await ask({ cmd: "hold", kind: "check" });
  await ask({ cmd: "stop" });
  assert.equal((await ask({ cmd: "wait", ms: 10 })).how, "stop");
  assert.match((await ask({ cmd: "click_at", x: 10, y: 10 })).error, /check for a person|pressed Stop/);
});

test("a page that is stuck says so, and the way out works", { skip }, async (t) => {
  let port = "", late = false, asks = 0;
  const { ask, asked, crash, device, url } = await start(t, {
    ...PAGES,
    // The site answers once, and then not again until `late` is over.
    "/check": () => (late && ++asks > 1 ? undefined : PAGES["/check"].replace("PORT", port)),
  });
  port = new URL(url("x")).port;
  const loads = ["hcaptcha.com"], size = { w: 393, h: 600, scale: 3 };
  const took = async (what) => { const from = Date.now(); await what; return Date.now() - from; };

  // The site doesn't send its page again when the check's files are let in.
  late = true;
  await ask({ cmd: "open", url: url("walled.test", "/check") });
  let hold;
  assert.ok(await took(ask({ cmd: "hold", kind: "check", loads }).then((h) => { hold = h.hold; })) < 6000);
  let phone = device({ hold, size });
  await phone.until((m) => m.tick, 2500);
  await phone.until((m) => m.frame, 2500);
  const at = (await phone.until((m) => m.page, 2500)).page;
  assert.deepEqual([at.site, at.loading], ["walled.test", true]);
  // Loaded again once the site answers.
  late = false;
  phone.send({ go: "reload" });
  await phone.until((m) => m.page && !m.page.loading && m.page.wall === "check");
  late = true; asks = 1;
  phone.send({ go: "reload" });
  await phone.until((m) => m.page?.loading && m === phone.got.findLast((n) => n.page));
  assert.ok(await took(ask({ cmd: "release", how: "cancel" })) < 5000);
  assert.equal((await ask({ cmd: "wait", ms: 10 })).how, "cancel");

  // The tab crashes: it's opened again by itself, once.
  late = false;
  assert.equal((await ask({ cmd: "open", url: url("walled.test", "/login") })).ok, true);
  ({ hold } = await ask({ cmd: "hold", kind: "sign_in" }));
  phone = device({ hold, size });
  await phone.until((m) => m.frame);
  const before = asked.filter((a) => a === "GET /login").length;
  let seen = phone.got.length;
  const later = (find) => phone.until((m) => phone.got.indexOf(m) >= seen && find(m));
  crash();
  await later((m) => m.frame);
  await later((m) => m.page && !m.page.crashed && !m.page.loading);
  assert.equal(asked.filter((a) => a === "GET /login").length, before + 1);
  phone.send({ tap: { x: 40, y: 120 } });
  await later((m) => m.page?.focus?.kind === "password");

  // Again right away: now it's said, and Reload brings it back.
  seen = phone.got.length;
  crash();
  assert.equal((await later((m) => m.page?.crashed)).page.site, "walled.test");
  await sleep(1200);
  assert.ok(phone.got.at(-1).tick || phone.got.at(-2).tick);
  seen = phone.got.length;
  phone.send({ go: "reload" });
  await later((m) => m.frame);
  await later((m) => m.page && !m.page.crashed);
  await ask({ cmd: "release", how: "cancel" });

  // Kip's own turn: it's told, and nothing waits for good.
  crash();
  await sleep(500);
  assert.match((await ask({ cmd: "read" })).error, /crashed/);
  assert.match((await ask({ cmd: "open", url: url("walled.test", "/list") })).text, /List/);

  // A link that opens another tab: the person sees that one.
  ({ hold } = await ask({ cmd: "hold", kind: "check" }));
  phone = device({ hold, size });
  await phone.until((m) => m.frame);
  await sleep(500);
  seen = phone.got.length;
  phone.send({ tap: { x: 40, y: 120 } });
  for (let i = 0; i < 60 && !asked.includes("GET /plain"); i++) await sleep(50);
  await later((m) => m.frame);
  await ask({ cmd: "release", how: "back" });
  assert.match((await ask({ cmd: "read" })).text, /Hours/);
});
