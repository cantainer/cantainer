"use strict";
// Starts the `cant` binary of this machine's platform package as `canx` or `cant`
// (it dispatches on argv[0]). Node built-ins only; no shell, no downloads. Everything else,
// sandbox included, is the binary's: see design/ARCHITECTURE.md, "npm packages".

const childProcess = require("node:child_process");
const os = require("node:os");
const path = require("node:path");
const tty = require("node:tty");

// The platform packages there are: @cantainer/canx-PLATFORM-ARCH.
const PLATFORMS = { linux: ["x64", "arm64"], darwin: ["arm64"] };
// Forwarded to the binary. On a terminal, SIGINT and SIGQUIT already reach it through the
// foreground process group, so the launcher ignores them instead (one Ctrl-C, not two).
const ALWAYS = ["SIGTERM", "SIGHUP"];
const UNLESS_TERMINAL = ["SIGINT", "SIGQUIT"];

/**
 * Runs the binary as `name` with this process's arguments, and ends this process the way the
 * binary ended. `sys` replaces parts of the system, for tests only.
 */
function run(name, sys = {}) {
  const proc = sys.process || process;
  const platform = sys.platform || process.platform;
  const arch = sys.arch || process.arch;
  const resolve = sys.resolve || require.resolve;
  const spawn = sys.spawn || childProcess.spawn;
  const isatty = sys.isatty || tty.isatty;
  const fail = (message) => {
    proc.stderr.write(`${name}: ${message}\n`);
    proc.exitCode = 125;
  };

  if (!(PLATFORMS[platform] || []).includes(arch)) {
    return fail(
      `runs on Linux (x86_64, arm64) and on macOS on Apple silicon only; this is ${platform} ` +
        `${arch}: https://cantainer.github.io/cantainer/latest/getting-started/install/`,
    );
  }
  const pkg = `@cantainer/canx-${platform}-${arch}`;
  let binDir;
  try {
    binDir = path.join(path.dirname(resolve(`${pkg}/package.json`)), "bin");
  } catch {
    return fail(
      `${pkg} isn't installed (were optional dependencies omitted? reinstall without ` +
        "--omit=optional)",
    );
  }
  const binary = path.join(binDir, "cant");
  // A nested `cant` (a cant such as agent-sh running `cant run ...`) finds the binary, not
  // this launcher, which would need node inside the sandbox.
  const searchPath = proc.env.PATH ? `${binDir}:${proc.env.PATH}` : binDir;
  const child = spawn(binary, proc.argv.slice(2), {
    argv0: name,
    stdio: "inherit",
    env: { ...proc.env, PATH: searchPath },
  });

  const forwarded = isatty(0) ? ALWAYS : ALWAYS.concat(UNLESS_TERMINAL);
  const handlers = new Map();
  for (const signal of ALWAYS.concat(UNLESS_TERMINAL)) {
    const handler = forwarded.includes(signal) ? () => child.kill(signal) : () => {};
    handlers.set(signal, handler);
    proc.on(signal, handler);
  }
  const stopHandling = () => {
    for (const [signal, handler] of handlers) proc.removeListener(signal, handler);
  };
  child.on("error", (e) => {
    stopHandling();
    fail(`can't start ${binary}: ${e.message}`);
  });
  child.on("exit", (code, signal) => {
    stopHandling();
    if (signal === null) {
      proc.exitCode = code;
      return;
    }
    // Die the same way. Node ignores some signals (SIGPIPE): then exit as a shell reports it.
    // SIGUSR1 would start Node's inspector instead, so it gets only the exit status.
    proc.exitCode = 128 + os.constants.signals[signal];
    if (signal !== "SIGUSR1") proc.kill(proc.pid, signal);
  });
  return child;
}

module.exports = run;
