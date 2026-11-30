// 5.7: a port forwarded by the router itself (UPnP IGD), against a router that answers like a real one: the mapping,
// the public address, a taken port, carrier-grade NAT, renewal and removal, and an invite that carries the address.
import { strict as assert } from "node:assert";
import { createServer, type Server } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { PortMap, sharedAddress } from "../src/nat.js";
import { createMesh, decodeInvite } from "../src/mesh.js";

const SERVICE = "urn:schemas-upnp-org:service:WANIPConnection:1";

/** A router: its description, and the SOAP control of its WAN connection. */
async function router(o: { ip: string; taken?: number[] }): Promise<{ location: string; calls: { action: string; args: Record<string, string> }[]; server: Server }> {
  const calls: { action: string; args: Record<string, string> }[] = [];
  const server = createServer((req, res) => {
    if (req.method === "GET") {
      res.end(`<?xml version="1.0"?><root><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><deviceList><device><serviceList><service><serviceType>${SERVICE}</serviceType><controlURL>/ctl/IPConn</controlURL></service></serviceList></device></deviceList></device></root>`);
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
