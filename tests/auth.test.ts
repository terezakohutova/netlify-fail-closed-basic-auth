// npm test   (Node 22.18+ runs TypeScript directly; the function uses only Web APIs that Deno has too)
import { test } from "node:test";
import assert from "node:assert/strict";
import handler, { isAuthorized } from "../netlify/edge-functions/auth.ts";

type Env = Record<string, string | undefined>;
const passed = () => new Response("the protected page", { status: 200, headers: { "Cache-Control": "public, max-age=0" } });

async function call(env: Env, authorization?: string) {
  (globalThis as any).Netlify = { env: { get: (k: string) => env[k] } };
  const headers = new Headers();
  if (authorization !== undefined) headers.set("authorization", authorization);
  let nextCalled = false;
  const res = await handler(new Request("https://example.com/report", { headers }), {
    next: async () => { nextCalled = true; return passed(); },
  });
  return { res, nextCalled };
}

const basic = (s: string) => "Basic " + Buffer.from(s, "utf8").toString("base64");
const ENV = { BASIC_AUTH_PASSWORD: "correct horse", BASIC_AUTH_USER: "client" };

function assertLocked(res: Response, nextCalled: boolean) {
  assert.equal(res.status, 401);
  assert.equal(nextCalled, false, "the page must not be reached");
  assert.match(res.headers.get("www-authenticate") ?? "", /^Basic realm="[^"]+", charset="UTF-8"$/);
  assert.equal(res.headers.get("x-robots-tag"), "noindex, nofollow, noarchive");
  assert.equal(res.headers.get("cache-control"), "no-store");
}

test("good user and password pass through", async () => {
  const { res, nextCalled } = await call(ENV, basic("client:correct horse"));
  assert.equal(res.status, 200);
  assert.equal(nextCalled, true);
});

test("no Authorization header: 401 with noindex and no-store", async () => {
  const { res, nextCalled } = await call(ENV);
  assertLocked(res, nextCalled);
  assert.equal(await res.text(), "Authentication required.");
});

test("wrong password", async () => {
  const { res, nextCalled } = await call(ENV, basic("client:correct hors"));
  assertLocked(res, nextCalled);
});

test("wrong user", async () => {
  const { res, nextCalled } = await call(ENV, basic("admin:correct horse"));
  assertLocked(res, nextCalled);
});

test("fail closed: no password variable, nobody gets in, not even with an empty password", async () => {
  for (const env of [{}, { BASIC_AUTH_PASSWORD: "" }, { BASIC_AUTH_USER: "client" }]) {
    for (const h of [undefined, basic("client:"), basic(":"), basic("client:anything")]) {
      const { res, nextCalled } = await call(env, h);
      assertLocked(res, nextCalled);
    }
  }
});

test("broken base64 and malformed headers", async () => {
  for (const h of [
    "Basic !!!not-base64!!!",
    "Basic ",
    "Basic",
    "Bearer " + Buffer.from("client:correct horse").toString("base64"),
    "Basic " + Buffer.from("client:correct horse").toString("base64").slice(0, -3), // truncated
    basic("no colon at all"),
    "Basic " + Buffer.from([0x63, 0x3a, 0xff, 0xfe]).toString("base64"), // not UTF-8
    "",
  ]) {
    const { res, nextCalled } = await call(ENV, h);
    assertLocked(res, nextCalled);
  }
});

test("scheme is case-insensitive, password may contain a colon and non-ASCII", async () => {
  const env = { BASIC_AUTH_PASSWORD: "a:b:čř", BASIC_AUTH_USER: "client" };
  const token = Buffer.from("client:a:b:čř", "utf8").toString("base64");
  for (const h of ["Basic " + token, "basic " + token, "BASIC " + token]) {
    const { res } = await call(env, h);
    assert.equal(res.status, 200, h);
  }
});

test("no user configured: any user name, the password still counts", async () => {
  const env = { BASIC_AUTH_PASSWORD: "pw" };
  assert.equal((await call(env, basic("anyone:pw"))).res.status, 200);
  assert.equal((await call(env, basic(":pw"))).res.status, 200);
  assert.equal((await call(env, basic("anyone:nope"))).res.status, 401);
});

test("a prefix or an extension of the password is not enough", async () => {
  for (const p of ["correct", "correct horse ", "correct horsee", "Correct horse"]) {
    assert.equal(await isAuthorized(basic("client:" + p), "client", "correct horse"), false, p);
  }
});

test("a password made only of whitespace counts as no password", async () => {
  for (const pw of [" ", "   ", "\n", "\t "]) {
    const { res, nextCalled } = await call({ BASIC_AUTH_PASSWORD: pw, BASIC_AUTH_USER: "client" }, basic("client:" + pw));
    assertLocked(res, nextCalled);
  }
});

test("the protected page also gets noindex and no-store, whatever the origin sent", async () => {
  const { res } = await call(ENV, basic("client:correct horse"));
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.equal(res.headers.get("x-robots-tag"), "noindex, nofollow, noarchive");
  assert.equal(await res.text(), "the protected page");
});
