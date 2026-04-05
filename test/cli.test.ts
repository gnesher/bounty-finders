import test from "node:test";
import assert from "node:assert/strict";

import { createWebShutdownHandler, readOptionalFlag } from "../src/cli.ts";

test("readOptionalFlag supports both equals and split flag syntaxes", () => {
  assert.equal(readOptionalFlag(["--log-dir=/tmp/logs"], "--log-dir"), "/tmp/logs");
  assert.equal(readOptionalFlag(["--log-dir", "/tmp/logs"], "--log-dir"), "/tmp/logs");
  assert.equal(readOptionalFlag(["--until-empty"], "--log-dir"), null);
});

test("createWebShutdownHandler only closes the web server once", () => {
  let closeCalls = 0;
  let closeIdleCalls = 0;
  let closeAllCalls = 0;
  let closedCallback: (() => void) | null = null;
  let storeCloseCalls = 0;
  let exitCode: number | null = null;

  const server = {
    close(callback: () => void) {
      closeCalls += 1;
      closedCallback = callback;
      return this;
    },
    closeIdleConnections() {
      closeIdleCalls += 1;
    },
    closeAllConnections() {
      closeAllCalls += 1;
    }
  };

  const shutdown = createWebShutdownHandler(
    server,
    { close: () => void (storeCloseCalls += 1) },
    (code) => {
      exitCode = code;
    },
    60_000
  );

  shutdown();
  shutdown();

  assert.equal(closeCalls, 1);
  assert.equal(closeIdleCalls, 1);
  assert.equal(closeAllCalls, 1);
  assert.equal(storeCloseCalls, 0);
  assert.equal(exitCode, null);

  closedCallback?.();

  assert.equal(storeCloseCalls, 1);
  assert.equal(exitCode, 0);
});

test("createWebShutdownHandler forces exit when server close hangs", async () => {
  let closeCalls = 0;
  let closeAllCalls = 0;
  let storeCloseCalls = 0;
  let exitCode: number | null = null;

  const shutdown = createWebShutdownHandler(
    {
      close() {
        closeCalls += 1;
        return this;
      },
      closeAllConnections() {
        closeAllCalls += 1;
      }
    },
    { close: () => void (storeCloseCalls += 1) },
    (code) => {
      exitCode = code;
    },
    10
  );

  shutdown();
  await new Promise((resolve) => setTimeout(resolve, 30));

  assert.equal(closeCalls, 1);
  assert.equal(closeAllCalls, 2);
  assert.equal(storeCloseCalls, 1);
  assert.equal(exitCode, 0);
});
