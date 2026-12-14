// Decrypting service worker. Receives the AES key from the gate page, then serves every request under ./app/
// by fetching the encrypted chunks listed in the (encrypted) manifest and decrypting them in the browser.
let KEY = null, MAN = null;
const BASE = new URL("./", self.location).pathname;
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
async function tellStale(status) { /* a blob id from this session's manifest is gone: the portal was redeployed under us */
  try { (await self.clients.matchAll({ includeUncontrolled: true })).forEach(c => c.postMessage({ type: "svw-stale", status })); } catch (e) {}
}
async function blob(id) {
  const r = await fetch(BASE + "b/" + id + ".bin");
  if (!r.ok) { if (r.status === 404 || r.status === 410) tellStale(r.status); throw new Error("blob " + id + " " + r.status); }
  const buf = new Uint8Array(await r.arrayBuffer());
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: buf.slice(0, 12), additionalData: new TextEncoder().encode(id) }, KEY, buf.slice(12)));
}
self.addEventListener("message", async e => {
  if (e.data && e.data.type === "key") {
    try {
      KEY = await crypto.subtle.importKey("raw", e.data.raw, "AES-GCM", false, ["decrypt"]);
      MAN = JSON.parse(new TextDecoder().decode(await blob(e.data.mid)));
      e.ports[0].postMessage({ ok: true });
    } catch (err) {
      KEY = null; MAN = null;
      e.ports[0].postMessage({ ok: false, error: String(err) });
    }
  }
});
self.addEventListener("fetch", e => {
  let u;
  try { u = new URL(e.request.url); } catch { return; }
  if (u.origin !== self.location.origin || !u.pathname.startsWith(BASE + "app/")) return;
  e.respondWith((async () => {
    if (!KEY || !MAN) return new Response("Locked. Reload the portal and enter the password.", { status: 401 });
    let p = decodeURIComponent(u.pathname.slice((BASE + "app/").length)); if (p === "" || p.endsWith("/")) p += "index.html";
    const f = MAN.f[p]; if (!f) return new Response("Not found", { status: 404 });
    try {
      const parts = await Promise.all(f.c.map(blob));
      return new Response(new Blob(parts, { type: f.m }), { headers: { "content-type": f.m, "cache-control": "no-store" } });
    } catch (err) {
      return new Response("This portal was updated; reload the page.", { status: 503 });
    }
  })());
});
