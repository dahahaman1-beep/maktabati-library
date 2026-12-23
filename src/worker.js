const COOKIE = "maktabati_session";
const enc = new TextEncoder();

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
  });
}
function b64url(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function sign(payload, secret) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(await crypto.subtle.sign("HMAC", key, enc.encode(payload)));
}
async function makeSession(secret) {
  const payload = b64url(enc.encode(JSON.stringify({ exp: Date.now() + 8 * 60 * 60 * 1000 })));
  return payload + "." + await sign(payload, secret);
}
async function validSession(request, secret) {
  const raw = (request.headers.get("Cookie") || "").split(";").map(x => x.trim()).find(x => x.startsWith(COOKIE + "="));
  if (!raw) return false;
  const token = decodeURIComponent(raw.slice(COOKIE.length + 1));
  const [payload, sig] = token.split(".");
  if (!payload || !sig || await sign(payload, secret) !== sig) return false;
  try { return JSON.parse(atob(payload.replace(/-/g, "+").replace(/_/g, "/"))).exp > Date.now(); }
  catch { return false; }
}
function cookie(value, maxAge) {
  return `${COOKIE}=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;
}
async function body(req) { try { return await req.json(); } catch { return {}; } }

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) {
      if (request.method === "OPTIONS") return new Response(null, { headers: { "access-control-allow-origin": url.origin, "access-control-allow-headers": "content-type", "access-control-allow-methods": "GET,POST,PUT,DELETE" } });
      if (url.pathname === "/api/login" && request.method === "POST") {
        const data = await body(request);
        if (!env.ADMIN_PASSWORD || !env.AUTH_SECRET) return json({ error: "إعدادات الدخول غير مكتملة على Cloudflare." }, 500);
        if (data.password !== env.ADMIN_PASSWORD) return json({ error: "كلمة المرور غير صحيحة." }, 401);
        const token = await makeSession(env.AUTH_SECRET);
        return new Response(JSON.stringify({ ok: true }), { headers: { "content-type": "application/json", "set-cookie": cookie(token, 28800), "cache-control": "no-store" } });
      }
      if (url.pathname === "/api/logout" && request.method === "POST") return new Response(JSON.stringify({ ok: true }), { headers: { "content-type": "application/json", "set-cookie": cookie("", 0) } });
      if (url.pathname === "/api/me" && request.method === "GET") return json({ authenticated: await validSession(request, env.AUTH_SECRET || "") });
      if (!(await validSession(request, env.AUTH_SECRET || ""))) return json({ error: "يجب تسجيل الدخول أولاً." }, 401);

      try {
        if (url.pathname === "/api/books" && request.method === "GET") {
          const q = url.searchParams.get("q") || "";
          const result = await env.DB.prepare("SELECT * FROM books WHERE title LIKE ? OR author LIKE ? OR category LIKE ? ORDER BY id DESC")
            .bind(`%${q}%`, `%${q}%`, `%${q}%`).all();
          return json(result.results);
        }
        if (url.pathname === "/api/books" && request.method === "POST") {
          const d = await body(request);
          if (!d.title?.trim()) return json({ error: "عنوان الكتاب مطلوب." }, 400);
          const n = Math.max(1, Number(d.total_copies) || 1);
          const r = await env.DB.prepare("INSERT INTO books(title,author,category,isbn,total_copies,available_copies) VALUES(?,?,?,?,?,?)")
            .bind(d.title.trim(), d.author || "", d.category || "", d.isbn || "", n, n).run();
          return json({ id: r.meta.last_row_id }, 201);
        }
        if (url.pathname.startsWith("/api/books/") && request.method === "DELETE") {
          const id = Number(url.pathname.split("/").pop());
          const active = await env.DB.prepare("SELECT COUNT(*) n FROM loans WHERE book_id=? AND returned_at IS NULL").bind(id).first();
          if (active.n) return json({ error: "لا يمكن حذف كتاب له إعارات غير مُرجعة." }, 400);
          await env.DB.prepare("DELETE FROM books WHERE id=?").bind(id).run(); return json({ ok: true });
        }
        if (url.pathname === "/api/members" && request.method === "GET") return json((await env.DB.prepare("SELECT * FROM members ORDER BY id DESC").all()).results);
        if (url.pathname === "/api/members" && request.method === "POST") {
          const d = await body(request);
          if (!d.full_name?.trim()) return json({ error: "اسم المنخرط مطلوب." }, 400);
          const r = await env.DB.prepare("INSERT INTO members(full_name,phone,membership_no) VALUES(?,?,?)").bind(d.full_name.trim(), d.phone || "", d.membership_no || "").run();
          return json({ id: r.meta.last_row_id }, 201);
        }
        if (url.pathname.startsWith("/api/members/") && request.method === "DELETE") {
          const id = Number(url.pathname.split("/").pop());
          const active = await env.DB.prepare("SELECT COUNT(*) n FROM loans WHERE member_id=? AND returned_at IS NULL").bind(id).first();
          if (active.n) return json({ error: "لا يمكن حذف منخرط لديه إعارة نشطة." }, 400);
          await env.DB.prepare("DELETE FROM members WHERE id=?").bind(id).run(); return json({ ok: true });
        }
        if (url.pathname === "/api/loans" && request.method === "GET") {
          return json((await env.DB.prepare("SELECT loans.*,books.title book_title,members.full_name member_name FROM loans JOIN books ON books.id=loans.book_id JOIN members ON members.id=loans.member_id ORDER BY loans.id DESC").all()).results);
        }
        if (url.pathname === "/api/loans" && request.method === "POST") {
          const d = await body(request);
          const book = await env.DB.prepare("SELECT available_copies FROM books WHERE id=?").bind(Number(d.book_id)).first();
          const member = await env.DB.prepare("SELECT id FROM members WHERE id=?").bind(Number(d.member_id)).first();
          if (!book || !member) return json({ error: "اختر كتاباً ومنخرطاً صحيحين." }, 400);
          if (book.available_copies < 1) return json({ error: "لا توجد نسخ متاحة من هذا الكتاب." }, 400);
          if (!d.loan_date || !d.due_date) return json({ error: "تاريخا الإعارة والإرجاع مطلوبان." }, 400);
          await env.DB.batch([
            env.DB.prepare("INSERT INTO loans(book_id,member_id,loan_date,due_date) VALUES(?,?,?,?)").bind(Number(d.book_id), Number(d.member_id), d.loan_date, d.due_date),
            env.DB.prepare("UPDATE books SET available_copies=available_copies-1 WHERE id=?").bind(Number(d.book_id))
          ]);
          return json({ ok: true }, 201);
        }
        if (url.pathname.startsWith("/api/loans/") && url.pathname.endsWith("/return") && request.method === "POST") {
          const id = Number(url.pathname.split("/")[3]);
          const loan = await env.DB.prepare("SELECT book_id,returned_at FROM loans WHERE id=?").bind(id).first();
          if (!loan) return json({ error: "الإعارة غير موجودة." }, 404);
          if (!loan.returned_at) await env.DB.batch([
            env.DB.prepare("UPDATE loans SET returned_at=? WHERE id=?").bind(new Date().toISOString().slice(0,10), id),
            env.DB.prepare("UPDATE books SET available_copies=available_copies+1 WHERE id=?").bind(loan.book_id)
          ]);
          return json({ ok: true });
        }
        if (url.pathname === "/api/stats" && request.method === "GET") {
          const [books,members,loans,active] = await Promise.all([
            env.DB.prepare("SELECT COUNT(*) n FROM books").first(),
            env.DB.prepare("SELECT COUNT(*) n FROM members").first(),
            env.DB.prepare("SELECT COUNT(*) n FROM loans").first(),
            env.DB.prepare("SELECT COUNT(*) n FROM loans WHERE returned_at IS NULL").first()
          ]);
          return json({ books: books.n, members: members.n, loans: loans.n, active: active.n });
        }
        return json({ error: "المسار غير موجود." }, 404);
      } catch (e) { return json({ error: "حدث خطأ في قاعدة البيانات.", detail: e.message }, 500); }
    }
    return env.ASSETS.fetch(request);
  }
};
