// Tests only: server.mjs with a real Chromium and pages from a small site here.
//   EXEAT_BROWSER=/usr/bin/chromium node --test crates/exeat-cli/assets/browser/
import http from "node:http";
import net from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

export const skip = !process.env.EXEAT_BROWSER && "needs EXEAT_BROWSER";
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const ref = (text, words) => new RegExp(`\\[(e\\d+)\\] ${words}`).exec(text)?.[1];

/// `pages`: what the site answers, by address: a page, or a function of the
/// request that gives one. Every `*.test` name leads to the site.
export async function start(t, pages, more = {}) {
  const asked = [];
  let shown = "";
  const site = http.createServer((req, res) => {
    const path = req.url.split("?")[0];
    let body = "";
    req.on("data", (d) => { body += d; });
    req.on("end", () => {
      asked.push(`${req.method} ${req.url}${body ? " " + body : ""}`);
      let page = path === "/pixels" ? shown : pages[path];
      if (typeof page === "function") page = page(req, body);
      if (page === undefined) return; // hangs
      res.writeHead(200, { "content-type": "text/html" });
      res.end(page);
    });
  });
  await new Promise((r) => site.listen(0, "127.0.0.1", r));
  const { port } = site.address();
  const home = mkdtempSync(join(tmpdir(), "kip-real-"));
  const env = { ...process.env, HOME: home, EXEAT_BROWSER_NO_SHM: "1", ...more };
  for (const k of ["HTTPS_PROXY", "https_proxy"]) delete env[k];
  env.EXEAT_BROWSER_TEST_ARGS = JSON.stringify(["--host-resolver-rules=MAP * 127.0.0.1"]);
  const server = spawn(process.execPath, [fileURLToPath(new URL("./server.mjs", import.meta.url)), "serve"], { env, stdio: "ignore", detached: true });
  t.after(async () => {
    try { process.kill(-server.pid, "SIGKILL"); } catch { /* already gone */ }
    site.closeAllConnections();
    site.close();
    await sleep(200);
    rmSync(home, { recursive: true, force: true, maxRetries: 5 });
  });
  const ask = (body) => new Promise((resolve, reject) => {
    const req = http.request({ socketPath: `${home}/door`, method: "POST" }, (res) => {
      let s = "";
      res.on("data", (d) => { s += d; });
      res.on("end", () => resolve(JSON.parse(s)));
    });
    req.on("error", reject);
    req.end(JSON.stringify(body));
  });
  for (let i = 0; ; i++) { try { await ask({ cmd: "version" }); break; } catch (e) { if (i > 50) throw e; await sleep(100); } }

  /// The person's device: sends lines, keeps what came.
  const device = (first) => {
    const conn = net.connect(`${home}/live`);
    const got = [];
    let buf = "";
    conn.on("data", (d) => {
      buf += d;
      for (let i; (i = buf.indexOf("\n")) >= 0;) { got.push(JSON.parse(buf.slice(0, i))); buf = buf.slice(i + 1); }
    });
    conn.on("error", () => {});
    const send = (m) => conn.write(JSON.stringify(m) + "\n");
    send(first);
    const until = async (find, ms = 8000) => {
      for (const end = Date.now() + ms; Date.now() < end; await sleep(50)) { const m = got.findLast(find); if (m) return m; }
      throw new Error(`nothing came: ${find}`);
    };
    return { send, got, until, close: () => conn.destroy() };
  };

  /// The colors of a picture at these points, read back in the browser itself.
  const colors = async (image, points) => {
    shown = `<p id=o>wait</p><script>(async () => {
      const b = await createImageBitmap(new Blob([Uint8Array.from(atob("${image}"), (c) => c.charCodeAt(0))]));
      const c = new OffscreenCanvas(b.width, b.height).getContext("2d");
      c.drawImage(b, 0, 0);
      o.textContent = "colors" + JSON.stringify({ size: [b.width, b.height], at: ${JSON.stringify(points)}.map(([x, y]) => [...c.getImageData(x, y, 1, 1).data.slice(0, 3)]) }) + "end";
    })()</script>`;
    await ask({ cmd: "open", url: `http://pixels.test:${port}/pixels` });
    const { text } = await ask({ cmd: "read" });
    return JSON.parse(/colors(.*)end/.exec(text)[1]);
  };
  /// Ends the browser's tabs the hard way, as when the memory runs out.
  const crash = () => {
    for (const line of execFileSync("ps", ["-axo", "pid,pgid,args"], { encoding: "utf8" }).split("\n")) {
      const [, pid, group] = /^\s*(\d+)\s+(\d+).*--type=renderer/.exec(line) || [];
      if (Number(group) === server.pid) process.kill(Number(pid), "SIGKILL");
    }
  };
  return { ask, asked, crash, device, colors, home, url: (host, path = "/") => `http://${host}:${port}${path}` };
}
