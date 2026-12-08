<img src=".github/brand/header.png" alt="Acc. No. 013 · Fail-Closed Basic Auth: Password-protect a Netlify site with an Edge Function that fails closed: no password set, nobody gets in." width="100%">

# Netlify: a whole static site behind a password, failing closed

You want to send a client a dashboard or a report as a web page, but not to the whole internet. Netlify's built-in password protection is not on every plan, so the usual answer is a small Edge Function with HTTP Basic auth. Most snippets for it have the same three gaps:

1. **They fail open.** `if (password && header !== expected) return 401` lets everyone in the day the environment variable is missing, renamed or deleted. Here a missing, empty or whitespace-only `BASIC_AUTH_PASSWORD` means every request gets 401.
2. **The 401 is indexable and cacheable.** The `noindex` and `no-store` headers usually sit in `netlify.toml`, written with the protected pages in mind. Here the function sets `X-Robots-Tag: noindex` and `Cache-Control: no-store` on its own 401, and again on every page it lets through, so it does not depend on whether config headers reach a response (under `netlify dev`, for one, the protected page came back with `Cache-Control: public, max-age=0` despite `netlify.toml`).
3. **The password is compared with `===`**, which can return sooner the earlier the first wrong character is. Over the internet that is hard to exploit, but it costs nothing to avoid: both sides are hashed to SHA-256 and the 32 bytes are compared in full, with no early exit, so the time does not depend on where the first difference is. (Hashing takes one more SHA-256 block per 64 bytes, so a very long password shows its length at that coarse grain at most.) There is no test that could tell this apart from `===` by timing: a string compare costs nanoseconds next to the rest of the request, which is also why the difference is hard to exploit.

It also handles the edge cases without throwing: broken base64, a header without a colon, bytes that are not UTF-8 and a `Bearer` scheme are each a 401. The scheme is case-insensitive (`basic` works too), and a password may contain `:` and non-ASCII characters.

```
netlify/edge-functions/auth.ts   the function (one file, Web APIs only)
netlify.toml                     runs it on /*, security headers for the protected pages
site/                            a placeholder page and robots.txt (behind the password too)
```

## Use it

1. Copy `netlify/edge-functions/auth.ts` and the `[[edge_functions]]` block of `netlify.toml` into your site, or deploy this repo as it is and replace `site/`.
2. In Netlify, **Site configuration > Environment variables**: `BASIC_AUTH_PASSWORD` (required) and `BASIC_AUTH_USER` (optional; when empty, any user name is accepted and only the password counts). Never put them in the repo.
3. Deploy. Without the variable the site answers 401 to everyone, which is the point; set it and redeploy.

Two things to know:

- The function passes the request on unchanged, `Authorization` header included. If you add a `[[redirects]]` rule with status 200 that proxies to another origin, that origin receives the visitor's user name and password.
- Netlify Image CDN (`/.netlify/images?url=...`) fetches the source image in a subrequest without the visitor's credentials, so behind this function it answers 401. Link images directly instead.

Basic auth sends the password with every request, base64-encoded, not encrypted. It is fine over HTTPS (Netlify always serves HTTPS), and it is a door lock, not a vault: for anything sensitive enough to need accounts, per-person access or an audit trail, use a real login.

## Tests

```
npm test          # Node 22.18+ runs the TypeScript directly, no install
```

`tests/auth.test.ts` calls the function with a fake `Netlify.env` and checks: the right user and password pass; no header, a wrong password and a wrong user get 401 with `WWW-Authenticate`, `noindex` and `no-store`; no password variable, an empty one or one made only of whitespace locks everyone out, including someone sending that same value; broken base64, a truncated token, no colon, invalid UTF-8, `Bearer` and an empty header are 401; the scheme is case-insensitive and a password with `:` and diacritics works; no user configured accepts any user name; a prefix, an extension or a different case of the password fails; the page let through carries `noindex` and `no-store` even when the origin sent another `Cache-Control`.

[examples/netlify-dev-run.txt](examples/netlify-dev-run.txt) is the same function under `netlify dev --offline`, which runs it in Netlify's local Deno edge runtime: `curl` without credentials, with a wrong password, with broken base64, for `robots.txt`, with the right password, and then with no `BASIC_AUTH_PASSWORD` at all. A blind review also tried header variants (tabs, duplicates, comma-joined, base64url, null bytes, 10 MB headers), HEAD/OPTIONS/POST, encoded paths and `/.netlify/...` paths under `netlify dev`; all were refused without the right credentials. CI runs the tests on Node 22 and 24 and type-checks the function with Deno.

## License

MIT, see [LICENSE](LICENSE).

---

<sub>Acc. No. 013 in <a href="https://github.com/terezakohutova">Tereza Kohutová's collection</a> of tested tools for marketing work with Claude Code.</sub>
