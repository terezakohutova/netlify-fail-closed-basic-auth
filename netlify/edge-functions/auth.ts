// Puts the whole site behind HTTP Basic auth. The password lives only in the Netlify environment variable
// BASIC_AUTH_PASSWORD; BASIC_AUTH_USER is optional (empty = any user name). Without a password (or with one made
// only of whitespace, a copy-paste leftover) nobody gets in:
// a forgotten or deleted variable locks the site instead of opening it. The 401 carries noindex and no-store too,
// so neither a search engine nor a shared cache keeps anything, not even the login prompt.

declare const Netlify: { env: { get(name: string): string | undefined } };

const enc = new TextEncoder();

// Hash both sides to a fixed 32 bytes, then compare every byte with no early exit: the position of the first wrong
// character does not change how long the check takes. (Hashing a very long password takes one more SHA-256 block
// per 64 bytes, so its length shows at that coarse grain at most.)
async function sameSecret(a: string, b: string): Promise<boolean> {
  const [x, y] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  const p = new Uint8Array(x), q = new Uint8Array(y);
  let diff = 0;
  for (let i = 0; i < p.length; i++) diff |= p[i] ^ q[i];
  return diff === 0;
}

function credentials(header: string): [string, string] | null {
  const m = /^Basic +([A-Za-z0-9+/=]+) *$/i.exec(header);
  if (!m) return null;
  let raw: string;
  try {
    const bytes = Uint8Array.from(atob(m[1]), (c) => c.charCodeAt(0));
    raw = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null; // not base64, or not UTF-8
  }
  const i = raw.indexOf(":");
  return i < 0 ? null : [raw.slice(0, i), raw.slice(i + 1)];
}

export async function isAuthorized(header: string | null, user: string, password: string): Promise<boolean> {
  if (!password.trim()) return false; // fail closed
  const cred = credentials(header ?? "");
  if (!cred) return false;
  const [userOk, passOk] = await Promise.all([
    user ? sameSecret(cred[0], user) : Promise.resolve(true),
    sameSecret(cred[1], password),
  ]);
  return userOk && passOk;
}

export const REALM = "Private";

export default async (req: Request, context: { next: () => Promise<Response> }) => {
  const password = Netlify.env.get("BASIC_AUTH_PASSWORD") ?? "";
  const user = Netlify.env.get("BASIC_AUTH_USER") ?? "";
  if (await isAuthorized(req.headers.get("authorization"), user, password)) {
    // The protected pages get noindex and no-store from here too, not only from netlify.toml
    // (netlify dev, for one, serves them with its own Cache-Control).
    const res = await context.next();
    const out = new Response(res.body, res);
    out.headers.set("Cache-Control", "no-store");
    out.headers.set("X-Robots-Tag", "noindex, nofollow, noarchive");
    return out;
  }
  return new Response("Authentication required.", {
    status: 401,
    headers: {
      "WWW-Authenticate": `Basic realm="${REALM}", charset="UTF-8"`,
      "Cache-Control": "no-store",
      "X-Robots-Tag": "noindex, nofollow, noarchive",
      "Content-Type": "text/plain; charset=utf-8",
    },
  });
};
