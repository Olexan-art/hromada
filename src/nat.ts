// 5.7: reachable from the internet with nothing in between - this computer asks its own router to forward a port to it
// (UPnP IGD, or NAT-PMP), learns the router's public address, and keeps the mapping alive while it runs. Only this
// computer and its router talk: no server, no third party. Node's own dgram and http, no native code.
//
// Not every network allows it: a router with UPnP and NAT-PMP off, or a provider's carrier-grade NAT (the "public"
// address is itself private, shared with many customers) - then `reachable()` says so and why.
import { createSocket } from "node:dgram";
import { request } from "node:http";
import os from "node:os";

export interface NatStatus {
  /** How the port was opened, or why it was not. */
  via: "upnp" | "natpmp" | "none";
  /** The public address and port others can reach this computer at ("a.b.c.d:port"), when the router gave one. */
  external?: string;
  /** Global IPv6 addresses of this computer ("[addr]:port"): reachable directly where the router lets them in. */
  ipv6: string[];
  /** The router's "public" address is a shared private one (carrier-grade NAT): nothing from outside reaches it. */
  cgnat: boolean;
  /** Why the port is not open, in a sentence. */
  why?: string;
}

const SSDP = { host: "239.255.255.250", port: 1900 };
const SERVICES = ["urn:schemas-upnp-org:service:WANIPConnection:2", "urn:schemas-upnp-org:service:WANIPConnection:1", "urn:schemas-upnp-org:service:WANPPPConnection:1"];
const LEASE_S = 3600;

/** 100.64.0.0/10 (carrier-grade NAT) and the private ranges: an "external" address there is no public address. */
export function sharedAddress(ip: string): boolean {
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) return false;
  return p[0] === 0 || p[0] === 10 || (p[0] === 100 && p[1]! >= 64 && p[1]! < 128) || (p[0] === 172 && p[1]! >= 16 && p[1]! < 32) || (p[0] === 192 && p[1] === 168) || p[0] === 127 || (p[0] === 169 && p[1] === 254);
}

/** What a router's "external address" is: a public one, none (no internet there: 0.0.0.0, empty, not an address), or
 * a shared one (carrier-grade NAT, private). */
export function publicKind(ip: string | undefined): "public" | "none" | "shared" {
  if (!ip) return "none";
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((x) => !Number.isInteger(x) || x < 0 || x > 255) || p[0] === 0) return "none";
  return sharedAddress(ip) ? "shared" : "public";
}

/** The status for a router's answer: reachable at its public address, or why not. */
function statusOf(via: "upnp" | "natpmp", ip: string | undefined, port: number): NatStatus {
  const kind = publicKind(ip);
  if (kind === "public") return { via, external: `${ip}:${port}`, ipv6: [], cgnat: false };
  if (kind === "shared") return { via, ipv6: [], cgnat: true, why: `the router's own public address (${ip}) is shared by the provider (carrier-grade NAT)` };
  return { via, ipv6: [], cgnat: false, why: "the router has no internet connection now (it gives no public address)" };
}

/** This computer's global IPv6 addresses (not link-local fe80::/10, not unique-local fc00::/7). */
export function globalIpv6(): string[] {
  const out: string[] = [];
  for (const list of Object.values(os.networkInterfaces())) {
    for (const a of list ?? []) {
      if (a.family !== "IPv6" || a.internal) continue;
      const h = a.address.toLowerCase();
      if (h.startsWith("fe8") || h.startsWith("fe9") || h.startsWith("fea") || h.startsWith("feb") || h.startsWith("fc") || h.startsWith("fd") || h === "::1") continue;
      if (/^[23]/.test(h)) out.push(a.address);
    }
  }
  return [...new Set(out)];
}

/** The local IPv4 address on the same network as `host` (the router), to give it as the forward's target. */
function localFor(host: string): string | undefined {
  const want = host.split(".").slice(0, 3).join(".");
  let any: string | undefined;
  for (const list of Object.values(os.networkInterfaces())) {
    for (const a of list ?? []) {
      if (a.family !== "IPv4" || a.internal) continue;
      if (a.address.startsWith(`${want}.`)) return a.address;
      any ??= a.address;
    }
  }
  return any;
}

function http(url: string, o: { method?: string; headers?: Record<string, string>; body?: string; timeoutMs?: number } = {}): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    // the body's length said up front: many routers read no chunked body (miniupnpd sees an empty request: "Invalid Args")
    const headers = { ...(o.headers ?? {}), ...(o.body !== undefined ? { "Content-Length": String(Buffer.byteLength(o.body)) } : {}) };
    const req = request(url, { method: o.method ?? "GET", headers, timeout: o.timeoutMs ?? 4000 }, (res) => {
      const parts: Buffer[] = [];
      let size = 0;
      res.on("data", (b: Buffer) => {
        size += b.length;
        if (size > 1 << 20) req.destroy(new Error("too large"));
        else parts.push(b);
      });
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(parts).toString("utf8") }));
    });
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", reject);
    if (o.body) req.write(o.body);
    req.end();
  });
}

/** This computer's IPv4 addresses on its networks (not loopback). */
function localIpv4(): string[] {
  const out: string[] = [];
  for (const list of Object.values(os.networkInterfaces())) for (const a of list ?? []) if (a.family === "IPv4" && !a.internal) out.push(a.address);
  return out;
}

/**
 * An SSDP answer is taken only when its description is plain http on the very device that answered, and that device is
 * not this computer's loopback: on a shared network (a café, a hotel) anyone may answer, and a LOCATION pointing
 * elsewhere (a site, a local service) would make this computer send requests there.
 */
export function acceptLocation(loc: string, from: string): boolean {
  let u: URL;
  try {
    u = new URL(loc);
  } catch {
    return false;
  }
  return u.protocol === "http:" && u.hostname === from && !from.startsWith("127.") && from !== "0.0.0.0";
}

/** The addresses a home router usually has on the network of `addr`: .1, .254, .2. */
function gatewaysOf(addr: string): string[] {
  const net = addr.split(".").slice(0, 3).join(".");
  return [1, 254, 2].map((n) => `${net}.${n}`).filter((g) => g !== addr);
}

/**
 * Asks the network for an Internet Gateway Device (SSDP): the URLs of the descriptions that answered. Asked out of every
 * network of this computer: with a VPN, a virtual machine's or Docker's adapter, the default way out for multicast is
 * often not the one the router is on.
 */
export function discover(timeoutMs = 2500): Promise<string[]> {
  return new Promise((resolve) => {
    const found = new Set<string>();
    const socks: ReturnType<typeof createSocket>[] = [];
    const done = () => {
      for (const sock of socks) {
        try {
          sock.close();
        } catch {
          // closed already
        }
      }
      resolve([...found]);
    };
    for (const addr of localIpv4()) {
      const sock = createSocket({ type: "udp4", reuseAddr: true });
      socks.push(sock);
      sock.on("message", (m, from) => {
        const loc = /^location:\s*(\S+)/im.exec(m.toString("utf8"))?.[1];
        if (loc && acceptLocation(loc, from.address)) found.add(loc);
      });
      sock.on("error", () => undefined);
      sock.bind(0, addr, () => {
        try {
          sock.setMulticastInterface(addr);
        } catch {
          // an interface that takes no multicast
        }
        for (const st of ["urn:schemas-upnp-org:device:InternetGatewayDevice:1", "urn:schemas-upnp-org:device:InternetGatewayDevice:2", ...SERVICES]) {
          const msg = `M-SEARCH * HTTP/1.1\r\nHOST: ${SSDP.host}:${SSDP.port}\r\nMAN: "ssdp:discover"\r\nMX: 2\r\nST: ${st}\r\n\r\n`;
          sock.send(msg, SSDP.port, SSDP.host, () => undefined);
          // and to the usual router addresses directly: where multicast does not get through (some switches, bridges)
          for (const gw of gatewaysOf(addr)) sock.send(msg, SSDP.port, gw, () => undefined);
        }
      });
    }
    setTimeout(done, timeoutMs).unref?.();
  });
}

/** The control URL and service type of the router's WAN connection, from its description. */
export async function controlOf(location: string): Promise<{ url: string; service: string } | undefined> {
  const { body } = await http(location);
  const where = new URL(location);
  const base = /<URLBase>\s*([^<]+?)\s*<\/URLBase>/i.exec(body)?.[1] ?? where.origin;
  for (const service of SERVICES) {
    const at = body.indexOf(service);
    if (at < 0) continue;
    const ctl = /<controlURL>\s*([^<]+?)\s*<\/controlURL>/i.exec(body.slice(at))?.[1];
    if (!ctl) continue;
    let url: URL;
    try {
      url = new URL(ctl, base);
    } catch {
      continue;
    }
    // the router's own control, not an address elsewhere the description names
    if (url.protocol !== "http:" || url.hostname !== where.hostname) continue;
    return { url: url.toString(), service };
  }
  return undefined;
}

async function soap(ctl: { url: string; service: string }, action: string, args: Record<string, string | number>): Promise<string> {
  const inner = Object.entries(args)
    .map(([k, v]) => `<${k}>${String(v).replace(/[<&>]/g, (c) => `&#${c.charCodeAt(0)};`)}</${k}>`)
    .join("");
  const body = `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:${action} xmlns:u="${ctl.service}">${inner}</u:${action}></s:Body></s:Envelope>`;
  const r = await http(ctl.url, { method: "POST", body, headers: { "Content-Type": 'text/xml; charset="utf-8"', SOAPAction: `"${ctl.service}#${action}"` } });
  if (r.status !== 200) {
    const code = /<errorCode>\s*(\d+)\s*<\/errorCode>/i.exec(r.body)?.[1];
    throw Object.assign(new Error(`${action}: ${r.status}${code ? ` (UPnP error ${code})` : ""}`), { upnpCode: code ? Number(code) : undefined });
  }
  return r.body;
}

const tag = (xml: string, name: string) => new RegExp(`<${name}>\\s*([^<]*?)\\s*</${name}>`, "i").exec(xml)?.[1];

/** NAT-PMP (RFC 6886) to the router: its public address, and a TCP mapping. */
function natpmp(gateway: string, port: number, lifetime: number): Promise<{ external: string; port: number } | undefined> {
  return new Promise((resolve) => {
    const sock = createSocket("udp4");
    let ip: string | undefined;
    const finish = (v: { external: string; port: number } | undefined) => {
      try {
        sock.close();
      } catch {
        // closed already
      }
      resolve(v);
    };
    sock.on("error", () => finish(undefined));
    sock.on("message", (m) => {
      if (m.length < 8 || m[0] !== 0) return;
      const op = m[1]!;
      const result = m.readUInt16BE(2);
      if (result !== 0) return finish(undefined);
      if (op === 128 && m.length >= 12) ip = `${m[8]}.${m[9]}.${m[10]}.${m[11]}`;
      if (op === 130 && m.length >= 16 && ip) finish({ external: ip, port: m.readUInt16BE(10) });
    });
    sock.bind(0, () => {
      sock.send(Buffer.from([0, 0]), 5351, gateway);
      const map = Buffer.alloc(12);
      map[0] = 0;
      map[1] = 2; // TCP
      map.writeUInt16BE(port, 4);
      map.writeUInt16BE(port, 6);
      map.writeUInt32BE(lifetime, 8);
      setTimeout(() => sock.send(map, 5351, gateway), 200).unref?.();
    });
    setTimeout(() => finish(undefined), 2500).unref?.();
  });
}

/**
 * Keeps a port of this computer reachable from the internet while it runs: maps it on the router (UPnP, else NAT-PMP),
 * renews the mapping, and removes it on stop. `status()` says what came of it.
 */
export class PortMap {
  private st: NatStatus = { via: "none", ipv6: [], cgnat: false, why: "not tried yet" };
  private timer: ReturnType<typeof setInterval> | undefined;
  private ctl: { url: string; service: string } | undefined;
  private mapped = 0;
  private pmpGateway: string | undefined;
  private stopped = false;

  constructor(
    private port: number,
    private o: {
      /** a router's description URL (tests), instead of asking the network */ location?: string;
      /** name shown in the router's list */ label?: string;
      /** 5.7.1: the public address changed (the router answered late, the provider gave a new one, another network) */ changed?: (st: NatStatus) => void;
    } = {},
  ) {}

  status(): NatStatus {
    return { ...this.st, ipv6: globalIpv6().map((a) => `[${a}]:${this.port}`) };
  }

  async start(): Promise<NatStatus> {
    await this.open();
    // renewed at half the lease: a router that restarted gets the mapping back within half an hour
    this.timer = setInterval(() => void this.open(), (LEASE_S / 2) * 1000);
    this.timer.unref?.();
    return this.status();
  }

  /** 5.7.1: asks the router again from scratch - after a wake, or on another network (another router, another address). */
  async refresh(): Promise<NatStatus> {
    this.ctl = undefined;
    this.mapped = 0;
    await this.open();
    return this.status();
  }

  private async open(): Promise<void> {
    if (this.stopped) return;
    const before = this.st.external;
    try {
      await this.openOnce();
    } finally {
      if (this.st.external !== before) this.o.changed?.(this.status());
    }
  }

  private async openOnce(): Promise<void> {
    try {
      if (!this.ctl) {
        const locations = this.o.location ? [this.o.location] : await discover();
        for (const loc of locations) {
          this.ctl = await controlOf(loc).catch(() => undefined);
          if (this.ctl) break;
        }
      }
      if (this.ctl) {
        const host = new URL(this.ctl.url).hostname;
        const client = localFor(host);
        // the same external port when it is free, else the next ones (another computer behind the router may hold it)
        let ext = this.mapped || this.port;
        for (let tries = 0; ; tries++) {
          try {
            await soap(this.ctl, "AddPortMapping", { NewRemoteHost: "", NewExternalPort: ext, NewProtocol: "TCP", NewInternalPort: this.port, NewInternalClient: client ?? "", NewEnabled: 1, NewPortMappingDescription: this.o.label ?? "hromada", NewLeaseDuration: LEASE_S });
            break;
          } catch (e) {
            const code = (e as { upnpCode?: number }).upnpCode;
            // 725: only permanent leases here; 718: the port is taken
            if (code === 725) {
              await soap(this.ctl, "AddPortMapping", { NewRemoteHost: "", NewExternalPort: ext, NewProtocol: "TCP", NewInternalPort: this.port, NewInternalClient: client ?? "", NewEnabled: 1, NewPortMappingDescription: this.o.label ?? "hromada", NewLeaseDuration: 0 });
              break;
            }
            if (code !== 718 || tries > 8) throw e;
            ext = 20_000 + Math.floor(Math.random() * 40_000);
          }
        }
        this.mapped = ext;
        this.st = statusOf("upnp", tag(await soap(this.ctl, "GetExternalIPAddress", {}), "NewExternalIPAddress"), ext);
        return;
      }
      // no UPnP: NAT-PMP to the usual router addresses of each network of this computer, all at once
      const tries = localIpv4().flatMap(gatewaysOf);
      const answers = await Promise.all(tries.map((gw) => natpmp(gw, this.port, LEASE_S).then((r) => (r ? { gw, ...r } : undefined))));
      const hit = answers.find((a) => a !== undefined);
      if (hit) this.pmpGateway = hit.gw;
      const pmp = hit ? { external: hit.external, port: hit.port } : undefined;
      if (pmp) {
        this.mapped = pmp.port;
        this.st = statusOf("natpmp", pmp.external, pmp.port);
        return;
      }
      this.st = { via: "none", ipv6: [], cgnat: false, why: "the router answers neither UPnP nor NAT-PMP (off in its settings, or not supported)" };
    } catch (e) {
      this.ctl = undefined;
      this.st = { via: "none", ipv6: [], cgnat: false, why: `the router refused: ${(e as Error).message}` };
    }
  }

  /** Removes the mapping (best effort: a router that is gone forgets it when the lease runs out). */
  async stop(): Promise<void> {
    this.stopped = true;
    if (this.timer) clearInterval(this.timer);
    if (this.ctl && this.mapped) await soap(this.ctl, "DeletePortMapping", { NewRemoteHost: "", NewExternalPort: this.mapped, NewProtocol: "TCP" }).catch(() => undefined);
    else if (this.st.via === "natpmp" && this.pmpGateway) await natpmp(this.pmpGateway, this.port, 0);
  }
}
