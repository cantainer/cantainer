// An MCP client in Node spawns the server with stdio "pipe": libuv makes socketpairs.
const cp = require("child_process"), path = require("path");
const CAN = path.resolve("can-memory"), H = process.env.HOME;
const args = ["-f", "profiles/memory.sb", "-D", `CAN=${CAN}`, "-D", "DATA=/x", "-D", `HOME=${H}`, ...[1,2,3,4,5].flatMap(i => ["-D", `A${i}=/x`]),
  `${CAN}/bin/node`, "-e", 'process.stdin.on("data",d=>process.stdout.write("read "+d)); process.stdin.on("end",()=>process.exit(5))'];
const p = cp.spawn("/usr/bin/sandbox-exec", args, { stdio: ["pipe", "pipe", "pipe"], env: {} });
let out = "", err = ""; p.stdout.on("data", d => out += d); p.stderr.on("data", d => err += d);
p.stdin.end("hello\n");
p.on("exit", (c, s) => console.log(`exit ${c} ${s || ""} stdout=${JSON.stringify(out)} stderr=${JSON.stringify(err.split("\n")[0])}`));
