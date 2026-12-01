// 5.7: a port forwarded by the router itself (UPnP IGD), against a router that answers like a real one: the mapping,
// the public address, a taken port, carrier-grade NAT, renewal and removal, and an invite that carries the address.
import { strict as assert } from "node:assert";
import { createServer, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { PortMap, acceptLocation, controlOf, publicKind, sharedAddress } from "../src/nat.js";
import { createMesh, decodeInvite, joinMesh } from "../src/mesh.js";

const SERVICE = "urn:schemas-upnp-org:service:WANIPConnection:1";

/** A router: its description, and the SOAP control of its WAN connection. */
async function router(o: { ip: string; taken?: number[]; control?: string }): Promise<{ location: string; calls: { action: string; args: Record<string, string> }[]; server: Server }> {
  const calls: { action: string; args: Record<string, string> }[] = [];
  const server = createServer((req, res) => {
    if (req.method === "GET") {
      res.end(`<?xml version="1.0"?><root><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><deviceList><device><serviceList><service><serviceType>${SERVICE}</serviceType><controlURL>${o.control ?? "/ctl/IPConn"}</controlURL></service></serviceList></device></deviceList></device></root>`);
      return;
    }
    let body = "";
    req.on("data", (b) => (body += b));
    req.on("end", () => {
      const action = /#(\w+)"/.exec(String(req.headers.soapaction))?.[1] ?? "?";
      const args: Record<string, string> = {};
      for (const m of body.matchAll(/<(New\w+)>([^<]*)<\/\1>/g)) args[m[1]!] = m[2]!;
      calls.push({ action, args });
      if (action === "AddPortMapping" && o.taken?.includes(Number(args.NewExternalPort))) {
        res.statusCode = 500;
        res.end(`<s:Envelope><s:Body><s:Fault><detail><UPnPError><errorCode>718</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>`);
        return;
      }
      const out = action === "GetExternalIPAddress" ? `<NewExternalIPAddress>${o.ip}</NewExternalIPAddress>` : "";
      res.end(`<?xml version="1.0"?><s:Envelope><s:Body><u:${action}Response xmlns:u="${SERVICE}">${out}</u:${action}Response></s:Body></s:Envelope>`);
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as { port: number }).port;
  return { location: `http://127.0.0.1:${port}/desc.xml`, calls, server };
}

test("5.7 nat: the router forwards the port, tells the public address, and forgets it on stop", async () => {
  const r = await router({ ip: "203.0.113.7" });
  const map = new PortMap(41820, { location: r.location, label: "hromada test" });
  const st = await map.start();
  assert.equal(st.via, "upnp");
  assert.equal(st.external, "203.0.113.7:41820");
  assert.equal(st.cgnat, false);
  const add = r.calls.find((c) => c.action === "AddPortMapping")!;
  assert.equal(add.args.NewExternalPort, "41820");
  assert.equal(add.args.NewInternalPort, "41820");
  assert.equal(add.args.NewProtocol, "TCP");
  assert.equal(add.args.NewPortMappingDescription, "hromada test");
  await map.stop();
  assert.ok(r.calls.some((c) => c.action === "DeletePortMapping" && c.args.NewExternalPort === "41820"), "the mapping is removed on stop");
  r.server.close();
});

test("5.7 nat: a port another computer holds on the router: another external port", async () => {
  const r = await router({ ip: "203.0.113.7", taken: [41821] });
  const map = new PortMap(41821, { location: r.location });
  const st = await map.start();
  assert.equal(st.via, "upnp");
  const ext = Number(st.external!.split(":")[1]);
  assert.notEqual(ext, 41821);
  assert.ok(r.calls.filter((c) => c.action === "AddPortMapping").length >= 2);
  await map.stop();
  r.server.close();
});

test("5.7 nat: carrier-grade NAT is told as such - no public address to give", async () => {
  assert.equal(sharedAddress("100.64.3.9"), true);
  assert.equal(sharedAddress("192.168.0.4"), true);
  assert.equal(sharedAddress("203.0.113.7"), false);
  const r = await router({ ip: "100.72.10.20" });
  const map = new PortMap(41822, { location: r.location });
  const st = await map.start();
  assert.equal(st.cgnat, true);
  assert.equal(st.external, undefined);
  assert.match(st.why ?? "", /carrier-grade NAT/);
  await map.stop();
  r.server.close();
});

test("5.7 nat: no router answering: said plainly", async () => {
  const map = new PortMap(41823, { location: "http://127.0.0.1:9/nothing.xml" });
  const st = await map.start();
  assert.equal(st.via, "none");
  assert.ok(st.why);
  await map.stop();
});

test("5.7 nat: an invite carries the public address the router gave", async () => {
  const r = await router({ ip: "198.51.100.23" });
  const mesh = await createMesh({ dir: mkdtempSync(join(tmpdir(), "hromada-nat-")), name: "home", discovery: false, nat: { location: r.location } } as Parameters<typeof createMesh>[0]);
  try {
    const st = mesh.reachable();
    assert.equal(st?.external, `198.51.100.23:${mesh.port}`);
    const inv = decodeInvite(mesh.createInvite({ ttl: "10m" }));
    assert.ok(inv.addrs.includes(`198.51.100.23:${mesh.port}`), `the invite carries ${JSON.stringify(inv.addrs)}`);
  } finally {
    await mesh.stop();
    r.server.close();
  }
});

test("5.7 nat: a stranger on the network cannot send this computer elsewhere (SSDP answers, control URLs)", async () => {
  // the description must be plain http on the very device that answered, never loopback
  assert.equal(acceptLocation("http://192.168.1.1:5000/rootDesc.xml", "192.168.1.1"), true);
  assert.equal(acceptLocation("http://192.168.1.1:5000/rootDesc.xml", "192.168.1.77"), false, "a description on another device");
  assert.equal(acceptLocation("http://example.com/x.xml", "192.168.1.77"), false, "a site elsewhere");
  assert.equal(acceptLocation("http://127.0.0.1:8080/admin", "127.0.0.1"), false, "the loopback of this computer");
  assert.equal(acceptLocation("https://192.168.1.1/x.xml", "192.168.1.1"), false, "not plain http");
  assert.equal(acceptLocation("file:///etc/passwd", "192.168.1.1"), false);
  // a description naming a control URL on another host is not followed
  const r = await router({ ip: "203.0.113.7", control: "http://198.51.100.9/ctl" });
  assert.equal(await controlOf(r.location), undefined);
  const map = new PortMap(41824, { location: r.location });
  const st = await map.start();
  assert.equal(st.via, "none");
  assert.ok(!r.calls.length, "no request went anywhere");
  await map.stop();
  r.server.close();
});

test("5.7 nat: a router with no internet (0.0.0.0) is not taken as reachable", async () => {
  assert.equal(publicKind("0.0.0.0"), "none");
  assert.equal(publicKind(""), "none");
  assert.equal(publicKind("300.1.2.3"), "none");
  assert.equal(publicKind("100.70.1.1"), "shared");
  assert.equal(publicKind("203.0.113.7"), "public");
  assert.equal(sharedAddress("256.1.1.1"), false);
  const r = await router({ ip: "0.0.0.0" });
  const map = new PortMap(41825, { location: r.location });
  const st = await map.start();
  assert.equal(st.external, undefined);
  assert.equal(st.cgnat, false);
  assert.match(st.why ?? "", /no internet connection/);
  await map.stop();
  r.server.close();
});

const until = async (ok: () => boolean, ms = 8000) => {
  const t0 = Date.now();
  while (!ok()) {
    if (Date.now() - t0 > ms) return false;
    await new Promise((r) => setTimeout(r, 50));
  }
  return true;
};

test("5.7.1 nat: a new public address (the provider changed it) is told to the members at once", async () => {
  const r = await router({ ip: "198.51.100.23" });
  const fast = { discoveryPort: 0, node: { timings: { pingMs: 200, silentMs: 2000 } } };
  const A = await createMesh({ dir: mkdtempSync(join(tmpdir(), "hromada-nat-a-")), name: "home", ...fast, nat: { location: r.location, announce: ["home.example.org:41999"] } } as Parameters<typeof createMesh>[0]);
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: mkdtempSync(join(tmpdir(), "hromada-nat-b-")), name: "laptop", ...fast, nat: { location: r.location } } as Parameters<typeof joinMesh>[1]);
  let r2: Awaited<ReturnType<typeof router>> | undefined;
  try {
    // the public address (it comes in the invite too) and the announced name (dynamic DNS: only from the device)
    assert.ok(await until(() => B.addrsOf(A.dev).includes(`198.51.100.23:${A.port}`) && B.addrsOf(A.dev).includes("home.example.org:41999"), 15_000), `the laptop knows where the home is: ${JSON.stringify(B.addrsOf(A.dev))}`);
    // the provider gives the home a new address: asked again, it goes to the laptop without waiting
    r2 = await router({ ip: "203.0.113.99" });
    (A as unknown as { portMap: { o: { location?: string } } }).portMap.o.location = r2.location;
    await A.reconnectNow();
    assert.equal(A.reachable()?.external, `203.0.113.99:${A.port}`);
    assert.ok(await until(() => B.addrsOf(A.dev)[0] === `203.0.113.99:${A.port}`), `the new address first: ${JSON.stringify(B.addrsOf(A.dev))}`);
  } finally {
    await B.stop();
    await A.stop();
    r.server.close();
    r2?.server.close();
  }
});
