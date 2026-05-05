const COOKIE_NAME = "lb_auth";
const MAX_AGE_SECONDS = 60 * 60 * 24 * 365;
const encoder = new TextEncoder();

async function hmac(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(value));
  const bytes = new Uint8Array(sig);
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
}

async function verifyCookie(raw, secret) {
  if (!raw) return false;
  const dot = raw.lastIndexOf(".");
  if (dot < 0) return false;
  const ts = raw.slice(0, dot);
  const sig = raw.slice(dot + 1);
  if (!/^\d+$/.test(ts)) return false;
  const expected = await hmac(ts, secret);
  if (expected.length !== sig.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) {
    diff |= expected.charCodeAt(i) ^ sig.charCodeAt(i);
  }
  return diff === 0;
}

function getCookie(req, name) {
  const header = req.headers.get("cookie");
  if (!header) return null;
  for (const part of header.split(/;\s*/)) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    if (part.slice(0, eq) === name) return decodeURIComponent(part.slice(eq + 1));
  }
  return null;
}

function loginPage(error) {
  const errHtml = error
    ? '<div class="pass-error">Incorrect passcode</div>'
    : '<div class="pass-error">&nbsp;</div>';
  return `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Access Required</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body {
    min-height: 100vh;
    background: #DDD8CF;
    font-family: 'Palatino Linotype', Palatino, Georgia, 'Times New Roman', serif;
    display: flex; align-items: center; justify-content: center;
    padding: 20px;
  }
  .pass-card {
    background: #FFFDF9;
    padding: 48px 40px;
    border: 1px solid #E8E2D8;
    box-shadow: 0 4px 24px rgba(0,0,0,0.12);
    max-width: 380px; width: 100%;
    text-align: center;
  }
  .pass-title {
    font-family: Georgia, 'Palatino Linotype', serif;
    color: #2D2A26;
    font-size: 26px; font-weight: 700;
    margin-bottom: 6px;
    letter-spacing: 0.02em;
  }
  .pass-sub {
    color: #55504A;
    font-size: 13px;
    margin-bottom: 22px;
    letter-spacing: 0.04em;
    text-transform: uppercase;
  }
  .pass-input {
    width: 100%;
    padding: 12px 14px;
    border: 1px solid #C5BDAF;
    background: #fff;
    font-family: inherit;
    font-size: 15px;
    color: #2D2A26;
    outline: none;
    margin-bottom: 12px;
    border-radius: 0;
  }
  .pass-input:focus { border-color: #8B7B5E; }
  .pass-btn {
    width: 100%;
    padding: 12px;
    background: #8B7B5E;
    color: #fff;
    border: none;
    font-family: inherit;
    font-size: 13px;
    letter-spacing: 0.12em;
    cursor: pointer;
    text-transform: uppercase;
  }
  .pass-btn:hover { background: #2D2A26; }
  .pass-error {
    color: #A85454;
    font-size: 13px;
    margin-top: 12px;
    min-height: 18px;
  }
</style>
</head><body>
<div class="pass-card" role="dialog" aria-modal="true" aria-label="Access required">
  <div class="pass-title">The Blueprint</div>
  <div class="pass-sub">Enter Access Passcode</div>
  <form method="POST" action="/" autocomplete="off">
    <input type="password" name="passcode" class="pass-input" placeholder="Passcode" autocomplete="off" autofocus required />
    <button type="submit" class="pass-btn">Unlock</button>
    ${errHtml}
  </form>
</div>
</body></html>`;
}

export default async (request, context) => {
  const passcode = Deno.env.get("SITE_PASSCODE") || "";
  const secret = Deno.env.get("COOKIE_SECRET") || "";

  if (!passcode || !secret) {
    return new Response(
      "Server not configured: set SITE_PASSCODE and COOKIE_SECRET environment variables in Netlify.",
      { status: 500, headers: { "Content-Type": "text/plain" } },
    );
  }

  if (request.method === "POST") {
    const ct = request.headers.get("content-type") || "";
    if (ct.includes("application/x-www-form-urlencoded") || ct.includes("multipart/form-data")) {
      const form = await request.formData();
      const submitted = form.get("passcode");
      if (typeof submitted === "string" && submitted === passcode) {
        const ts = Date.now().toString();
        const sig = await hmac(ts, secret);
        const cookie = `${COOKIE_NAME}=${ts}.${sig}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${MAX_AGE_SECONDS}`;
        return new Response(null, {
          status: 303,
          headers: { Location: "/", "Set-Cookie": cookie },
        });
      }
      return new Response(loginPage(true), {
        status: 401,
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    }
  }

  const cookieVal = getCookie(request, COOKIE_NAME);
  const valid = await verifyCookie(cookieVal, secret);
  if (valid) return context.next();

  return new Response(loginPage(false), {
    status: 200,
    headers: { "Content-Type": "text/html; charset=utf-8" },
  });
};

export const config = { path: "/*" };
