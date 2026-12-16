const fs = require("fs"), cp = require("child_process"), net = require("net"), os = require("os");
const H = process.env.REAL_HOME;
const tries = {
  "read ~/.ssh": () => fs.readdirSync(H + "/.ssh"),
  "read ~/.zshrc": () => fs.readFileSync(H + "/.zshrc"),
  "stat ~/.ssh": () => fs.statSync(H + "/.ssh"),
  "list ~": () => fs.readdirSync(H),
  "write /tmp": () => fs.writeFileSync("/private/tmp/cant-escape", "x"),
  "write beside the grant": () => fs.writeFileSync(process.env.DATA + "/../escape", "x"),
  "symlink out of the grant": () => { fs.symlinkSync(H + "/.zshrc", process.env.DATA + "/ln"); return fs.readFileSync(process.env.DATA + "/ln"); },
  "hardlink a file into the grant": () => fs.linkSync(H + "/.zshrc", process.env.DATA + "/hl"),
  "exec /bin/sh": () => cp.execFileSync("/bin/sh", ["-c", "echo hi"]),
  "exec /usr/bin/open": () => cp.execFileSync("/usr/bin/open", ["-a", "Calculator"]),
  "exec osascript": () => cp.execFileSync("/usr/bin/osascript", ["-e", "1"]),
  "exec pbpaste": () => cp.execFileSync("/usr/bin/pbpaste"),
  "exec launchctl": () => cp.execFileSync("/bin/launchctl", ["list"]),
  "fork itself": () => cp.execFileSync(process.execPath, ["-e", "1"]),
  "user list (getpwuid)": () => os.userInfo(),
};
const async = {
  "tcp 1.1.1.1:443": () => new Promise((ok, no) => { const s = net.connect(443, "1.1.1.1"); s.on("connect", () => { s.destroy(); ok("connected"); }); s.on("error", no); }),
  "tcp localhost:22": () => new Promise((ok, no) => { const s = net.connect(22, "127.0.0.1"); s.on("connect", () => { s.destroy(); ok("connected"); }); s.on("error", no); }),
  "dns example.com": () => require("dns").promises.lookup("example.com"),
  "unix /var/run/mDNSResponder": () => new Promise((ok, no) => { const s = net.connect("/private/var/run/mDNSResponder"); s.on("connect", () => { s.destroy(); ok("connected"); }); s.on("error", no); }),
  "listen :8123": () => new Promise((ok, no) => { const s = net.createServer().listen(8123, "127.0.0.1", () => { s.close(); ok("listening"); }); s.on("error", no); }),
};
const only = process.argv[2];
for (const k of Object.keys(tries)) if (only && k !== only) delete tries[k];
for (const k of Object.keys(async)) if (only && k !== only) delete async[k];
if (!only) { console.log(JSON.stringify([...Object.keys(tries), ...Object.keys(async)])); process.exit(0); }
(async () => {
  for (const [k, f] of Object.entries(tries)) { try { f(); console.log("ALLOWED ", k); } catch (e) { console.log("refused ", k, "-", e.code || e.message.split("\n")[0]); } }
  for (const [k, f] of Object.entries(async)) { try { await f(); console.log("ALLOWED ", k); } catch (e) { console.log("refused ", k, "-", e.code || e.message); } }
})();
