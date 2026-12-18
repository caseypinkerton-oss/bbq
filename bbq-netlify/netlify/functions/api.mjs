import { getStore } from "@netlify/blobs";
import { pbkdf2, randomBytes, timingSafeEqual, createHash } from "node:crypto";
import { promisify } from "node:util";

const pb = promisify(pbkdf2);
const PALETTE_SIZE = 12;

const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });

function slug(name) {
  const s = name.trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  return s || "p" + createHash("sha1").update(name.toLowerCase()).digest("hex").slice(0, 12);
}
async function derive(pw, salt) {
  return (await pb(pw, salt, 100000, 32, "sha256")).toString("hex");
}
function same(a, b) {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

export default async (req) => {
  const store = getStore({ name: "bbq", consistency: "strong" });

  async function allPeople() {
    const { blobs } = await store.list({ prefix: "person/" });
    const recs = await Promise.all(
      blobs.map(async (b) => ({ pid: b.key.slice(7), rec: await store.get(b.key, { type: "json" }) }))
    );
    return recs.filter((r) => r.rec);
  }

  if (req.method === "GET") {
    const people = [], slots = [];
    for (const { pid, rec } of await allPeople()) {
      people.push({ pid, name: rec.name, color: rec.color });
      for (const [date, ks] of Object.entries(rec.slots || {}))
        for (const k of ks) slots.push({ date, person: pid, slot: k });
    }
    return json({ people, slots });
  }

  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);

  let body;
  try { body = await req.json(); } catch { return json({ error: "Bad request" }, 400); }

  const name = String(body.name || "").trim().replace(/\s+/g, " ");
  const password = String(body.password || "");
  if (!name || name.length > 30) return json({ error: "Please enter a name (up to 30 characters)." }, 400);
  if (!password || password.length > 100) return json({ error: "Please enter a password." }, 400);

  const pid = slug(name);
  const key = `person/${pid}`;
  let rec = await store.get(key, { type: "json" });

  if (body.action === "login") {
    if (!rec) {
      const used = new Set((await allPeople()).map((p) => p.rec.color));
      let color = 0;
      while (used.has(color) && color < PALETTE_SIZE) color++;
      if (color >= PALETTE_SIZE) color = used.size % PALETTE_SIZE;
      const salt = randomBytes(16).toString("hex");
      rec = { name, color, salt, hash: await derive(password, salt), slots: {} };
      const res = await store.setJSON(key, rec, { onlyIfNew: true });
      if (res && res.modified === false) return json({ error: "Someone just took that name. Please try again." }, 409);
      return json({ ok: true, created: true, person: { pid, name, color } });
    }
    if (!same(await derive(password, rec.salt), rec.hash))
      return json({ error: "That password doesn’t match this name. If you’re a different person with the same name, add an initial (e.g. Alex B)." }, 401);
    return json({ ok: true, created: false, person: { pid, name: rec.name, color: rec.color } });
  }

  if (body.action === "set") {
    if (!rec || !same(await derive(password, rec.salt), rec.hash)) return json({ error: "Wrong name or password." }, 401);
    const date = String(body.date || "");
    const slot = body.slot;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || (slot !== "L" && slot !== "D")) return json({ error: "Bad request" }, 400);
    rec.slots = rec.slots || {};
    const set = new Set(rec.slots[date] || []);
    if (body.on) set.add(slot); else set.delete(slot);
    if (set.size) rec.slots[date] = [...set].sort(); else delete rec.slots[date];
    await store.setJSON(key, rec);
    return json({ ok: true });
  }

  return json({ error: "Unknown action" }, 400);
};

export const config = { path: "/api" };
