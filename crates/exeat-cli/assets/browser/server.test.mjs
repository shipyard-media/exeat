// node --test crates/exeat-cli/assets/browser/
import { test } from "node:test";
import assert from "node:assert/strict";
import { siteOf, shouldLoad, refuseClick, refuseType } from "./server.mjs";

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
