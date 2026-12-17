"use strict";
// The npm launcher: `node --test packaging/npm/test/` (Node built-ins only).

const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");
const test = require("node:test");

const launcher = path.join(__dirname, "..", "lib", "launcher.js");
const run = require(launcher);

/** A platform package in a temporary directory whose `bin/cant` is the shell script `body`. */
function platformPackage(body, mode = 0o755) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "canx-test-"));
  const pkg = path.join(dir, "node_modules", "@cantainer", "canx-linux-x64");
  fs.mkdirSync(path.join(pkg, "bin"), { recursive: true });
  fs.writeFileSync(path.join(pkg, "package.json"), "{}\n");
  fs.writeFileSync(path.join(pkg, "bin", "cant"), `#!/bin/sh\n${body}\n`, { mode });
  return { dir, pkg, packageJson: path.join(pkg, "package.json") };
}

/** A stand-in for `process`, recording what the launcher does to it. */
function fakeProcess(argv = ["node", "canx"], env = { PATH: "/usr/bin" }) {
  const p = new EventEmitter();
  Object.assign(p, { argv, env, pid: 4242, exitCode: undefined, written: "", killed: [] });
  p.stderr = { write: (s) => (p.written += s) };
  p.kill = (pid, signal) => p.killed.push([pid, signal]);
  return p;
}

/** A stand-in for `spawn`: records the call and returns a child that records signals. */
function fakeSpawn() {
  const calls = [];
  const spawnFn = (file, args, options) => {
    const child = new EventEmitter();
    child.signals = [];
    child.kill = (signal) => child.signals.push(signal);
    calls.push({ file, args, options, child });
    return child;
  };
  return { calls, spawnFn };
}

const linux = (extra) => ({ platform: "linux", arch: "x64", ...extra });

test("other platforms are refused with 125", () => {
  for (const [platform, arch] of [
    ["darwin", "x64"],
    ["linux", "ia32"],
    ["win32", "x64"],
  ]) {
    const proc = fakeProcess();
    assert.equal(run("canx", { process: proc, platform, arch }), undefined);
    assert.equal(proc.exitCode, 125);
    assert.match(
      proc.written,
      new RegExp(`^canx: runs on Linux \\(x86_64, arm64\\) and on macOS on Apple silicon only; this is ${platform} ${arch}:`),
    );
  }
});

test("on a Mac with Apple silicon, the darwin package is the one", () => {
  const proc = fakeProcess();
  const asked = [];
  const resolve = (name) => {
    asked.push(name);
    throw new Error("Cannot find module");
  };
  run("canx", { process: proc, platform: "darwin", arch: "arm64", resolve });
  assert.deepEqual(asked, ["@cantainer/canx-darwin-arm64/package.json"]);
  assert.match(proc.written, /^canx: @cantainer\/canx-darwin-arm64 isn't installed/);
});

test("a missing platform package is named", () => {
  const proc = fakeProcess();
  const resolve = () => {
    throw new Error("Cannot find module");
  };
  run("cant", linux({ process: proc, resolve, arch: "arm64" }));
  assert.equal(proc.exitCode, 125);
  assert.equal(
    proc.written,
    "cant: @cantainer/canx-linux-arm64 isn't installed (were optional dependencies omitted? " +
      "reinstall without --omit=optional)\n",
  );
});

test("the binary starts as NAME, with the arguments, inherited stdio and its directory first on PATH", () => {
  const { packageJson, pkg } = platformPackage("exit 0");
  const proc = fakeProcess(["node", "/x/canx.js", "server-memory", "a b"]);
  const { calls, spawnFn } = fakeSpawn();
  run("canx", linux({ process: proc, resolve: () => packageJson, spawn: spawnFn, isatty: () => false }));
  assert.equal(calls.length, 1);
  const { file, args, options } = calls[0];
  assert.equal(file, path.join(pkg, "bin", "cant"));
  assert.deepEqual(args, ["server-memory", "a b"]);
  assert.equal(options.argv0, "canx");
  assert.equal(options.stdio, "inherit");
  assert.equal(options.env.PATH, `${path.join(pkg, "bin")}:/usr/bin`);
  // Without a PATH, just the binary's directory.
  const bare = fakeProcess(["node", "x"], {});
  const second = fakeSpawn();
  run("cant", linux({ process: bare, resolve: () => packageJson, spawn: second.spawnFn, isatty: () => false }));
  assert.equal(second.calls[0].options.env.PATH, path.join(pkg, "bin"));
});

test("signals: TERM and HUP always forwarded, INT and QUIT only without a terminal", () => {
  const { packageJson } = platformPackage("exit 0");
  for (const terminal of [true, false]) {
    const proc = fakeProcess();
    const { calls, spawnFn } = fakeSpawn();
    run("canx", linux({ process: proc, resolve: () => packageJson, spawn: spawnFn, isatty: () => terminal }));
    const child = calls[0].child;
    for (const signal of ["SIGTERM", "SIGHUP", "SIGINT", "SIGQUIT"]) proc.emit(signal);
    const expected = terminal
      ? ["SIGTERM", "SIGHUP"]
      : ["SIGTERM", "SIGHUP", "SIGINT", "SIGQUIT"];
    assert.deepEqual(child.signals, expected);
    // Once the binary is gone, the handlers are too.
    child.emit("exit", 0, null);
    for (const signal of ["SIGTERM", "SIGHUP", "SIGINT", "SIGQUIT"]) {
      assert.equal(proc.listenerCount(signal), 0);
    }
  }
});

test("the binary's exit status and signal become the launcher's", () => {
  const { packageJson } = platformPackage("exit 0");
  const ended = (code, signal) => {
    const proc = fakeProcess();
    const { calls, spawnFn } = fakeSpawn();
    run("canx", linux({ process: proc, resolve: () => packageJson, spawn: spawnFn, isatty: () => false }));
    calls[0].child.emit("exit", code, signal);
    return proc;
  };
  assert.equal(ended(0, null).exitCode, 0);
  assert.equal(ended(3, null).exitCode, 3);
  const killed = ended(null, "SIGTERM");
  assert.deepEqual(killed.killed, [[4242, "SIGTERM"]]);
  assert.equal(killed.exitCode, 128 + os.constants.signals.SIGTERM);
  // SIGUSR1 would start Node's inspector instead of ending the launcher: exit status only.
  const usr1 = ended(null, "SIGUSR1");
  assert.deepEqual(usr1.killed, []);
  assert.equal(usr1.exitCode, 128 + os.constants.signals.SIGUSR1);
});

test("a binary that can't start is reported with 125", () => {
  const { packageJson, pkg } = platformPackage("exit 0");
  const proc = fakeProcess();
  const { calls, spawnFn } = fakeSpawn();
  run("canx", linux({ process: proc, resolve: () => packageJson, spawn: spawnFn, isatty: () => false }));
  calls[0].child.emit("error", new Error("spawn EACCES"));
  assert.equal(proc.exitCode, 125);
  assert.equal(proc.written, `canx: can't start ${path.join(pkg, "bin", "cant")}: spawn EACCES\n`);
  assert.equal(proc.listenerCount("SIGTERM"), 0);
});

// ---- The real thing: a node process running the launcher, a shell script as the binary. ----

/** Starts `node driver.js ARGS` for a package whose binary is `body`; stdin is a pipe. */
function launch(body, args = [], mode) {
  const { dir, packageJson } = platformPackage(body, mode);
  const driver = path.join(dir, "driver.js");
  fs.writeFileSync(
    driver,
    `require(${JSON.stringify(launcher)})("canx", { platform: "linux", arch: "x64", ` +
      `resolve: () => ${JSON.stringify(packageJson)} });\n`,
  );
  const child = spawn(process.execPath, [driver, ...args], { stdio: ["pipe", "pipe", "pipe"] });
  let out = "";
  let err = "";
  child.stdout.on("data", (d) => (out += d));
  child.stderr.on("data", (d) => (err += d));
  const done = new Promise((resolve) =>
    child.on("close", (code, signal) => resolve({ code, signal, out: () => out, err: () => err })),
  );
  const said = (text) =>
    new Promise((resolve) => {
      const check = () => (out.includes(text) ? resolve() : setTimeout(check, 10));
      check();
    });
  return { child, done, said };
}

test("arguments, stdin and stdout go straight through; the exit status comes back", async () => {
  const { child, done } = launch('printf "[%s]\\n" "$@"; echo "PATH0=${PATH%%:*}"; cat; exit 3', [
    "a b",
    "'q'",
    "",
  ]);
  child.stdin.end("from stdin\n");
  const r = await done;
  assert.equal(r.code, 3);
  const lines = r.out().split("\n");
  assert.deepEqual(lines.slice(0, 3), ["[a b]", "['q']", "[]"]);
  assert.match(lines[3], /^PATH0=.*\/node_modules\/@cantainer\/canx-linux-x64\/bin$/);
  assert.equal(lines[4], "from stdin");
});

test("SIGTERM, and SIGINT without a terminal, reach the binary", async () => {
  for (const [signal, code] of [
    ["SIGTERM", 7],
    ["SIGINT", 5],
  ]) {
    const { child, done, said } = launch(
      "trap 'exit 7' TERM; trap 'exit 5' INT; echo ready; while :; do sleep 0.05; done",
    );
    await said("ready");
    child.kill(signal); // the launcher only, not its process group
    const r = await done;
    assert.equal(r.code, code, `${signal}: ${r.err()}`);
  }
});

test("a binary killed by a signal kills the launcher with it", async () => {
  const usr2 = await launch("kill -USR2 $$").done;
  assert.equal(usr2.signal, "SIGUSR2");
  // Node ignores SIGPIPE: the launcher exits as a shell would report it.
  const pipe = await launch("kill -PIPE $$").done;
  assert.equal(pipe.code, 128 + os.constants.signals.SIGPIPE);
});

test("a binary that isn't executable", async () => {
  const r = await launch("exit 0", [], 0o644).done;
  assert.equal(r.code, 125);
  assert.match(r.err(), /^canx: can't start .*\/bin\/cant: spawn .*EACCES\n$/);
});
