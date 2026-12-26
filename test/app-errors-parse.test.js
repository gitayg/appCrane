import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-errparse-'));
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
const { parseErrors, mergeStreams } = await import('../server/services/appErrors/parse.js');

const lines = (text, at = 1000) => text.split('\n').map((t) => ({ ts: at, text: t }));
const one = (text) => { const r = parseErrors(lines(text)); assert.equal(r.length, 1, JSON.stringify(r.map((x) => x.message))); return r[0]; };

test('a JavaScript exception is one error, named by its message, with its stack and file paths', () => {
  const e = one("server up\nTypeError: Cannot read properties of undefined (reading 'id')\n    at getUser (/app/server/users.js:14:20)\n    at process.processTicksAndRejections (node:internal/process/task_queues:105:5)\nnext line");
  assert.equal(e.kind, 'exception');
  assert.match(e.message, /^TypeError: Cannot read/);
  assert.match(e.sample, /\/app\/server\/users\.js:14:20/);
});

test('a Python traceback is one error named by its last line, chained ones included, and the logger line above it is not a second one', () => {
  const e = one('2026-12-26 10:00:00,123 ERROR in app: Exception on /x [GET]\nTraceback (most recent call last):\n  File "/app/a.py", line 3, in load\n    return d["k"]\nKeyError: \'k\'\n\nDuring handling of the above exception, another exception occurred:\n\nTraceback (most recent call last):\n  File "/app/b.py", line 9, in view\n    load()\nValueError: no record');
  assert.equal(e.message, 'ValueError: no record');
});

test('JSON logs count by level, with the error inside them; lower levels do not count', () => {
  assert.equal(parseErrors(lines('{"level":30,"msg":"Error: looks bad but is info"}\n{"level":"warn","msg":"x"}')).length, 0);
  const e = one('{"level":50,"msg":"save failed","err":{"message":"duplicate key","stack":"Error: duplicate key\\n    at save (/app/db.js:1:2)"}}');
  assert.equal(e.message, 'save failed: duplicate key');
  assert.equal(e.kind, 'exception');
});

test('Java, Go, Ruby, PHP and plain log levels are found', () => {
  for (const t of ['Exception in thread "main" java.lang.IllegalStateException: no config\n\tat com.acme.Main.main(Main.java:5)', 'panic: runtime error: index out of range [3] with length 2\n\ngoroutine 1 [running]:\nmain.main()\n\t/app/main.go:8 +0x1d',
    "/app/a.rb:3:in `run': undefined method (NoMethodError)", 'PHP Fatal error:  Uncaught Error: Call to undefined function x()', '2026-12-26T10:00:00Z ERROR payments: card service refused', 'time=x level=error msg="boom"', '2026/12/26 10:00:00 [error] 7#7: *1 connect() failed']) one(t);
});

test('ordinary lines are not errors', () => {
  assert.deepEqual(parseErrors(lines('0 errors found\nerror handling is ready\n(node:1) DeprecationWarning: old\nTrace: here\n    at x (/app/a.js:1:1)\nGET /error 200\n"GET /x HTTP/1.1" 404\nWARN slow\nerrors: none')).map((e) => e.message), []);
});

test('numbers and ids do not split an error in two; where it was thrown does', () => {
  const fp = (t) => one(t).fingerprint;
  assert.equal(fp('Error: order 17 not found\n    at a (/app/a.js:1:1)'), fp('Error: order 9912 not found\n    at a (/app/a.js:1:1)'));
  assert.notEqual(fp('Error: not found\n    at a (/app/a.js:1:1)'), fp('Error: not found\n    at b (/app/b.js:1:1)'));
});

test('secrets are removed from the message and the sample', () => {
  const e = one('Error: login failed for postgres://bob:hunter2@db/x token=abc123secret\n    at a (/app/a.js:1:1)');
  assert.doesNotMatch(e.message + e.sample, /hunter2|abc123secret/);
});

test('a 5xx in the access log counts, unless an exception in the same moment explains it', () => {
  const http = parseErrors(lines('10.0.0.1 - "GET /pay?card=1 HTTP/1.1" 500 12'));
  assert.equal(http[0].message, 'GET /pay answered 500');
  assert.equal(mergeStreams([http, parseErrors(lines('Error: x: y\n    at a (/a.js:1:1)', 2500))]).length, 1);
  assert.equal(mergeStreams([http]).length, 1);
});

test('hostile lines take linear time', () => {
  const t = Date.now();
  for (const c of [' ', 'a', 'A_', '(', '"', '[', 'Error', '1', 'at ']) parseErrors(Array.from({ length: 300 }, () => ({ ts: 1, text: c.repeat(16000) })));
  assert.ok(Date.now() - t < 5000, `${Date.now() - t} ms`);
});
