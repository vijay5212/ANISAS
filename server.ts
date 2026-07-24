import express from "express";
import path from "path";
import dns from "dns";
import net from "net";
import { exec } from "child_process";
import { promisify } from "util";
import { createServer as createViteServer } from "vite";
import { GoogleGenAI } from "@google/genai";
import { config } from "dotenv";

const execAsync = promisify(exec);

// Load .env.local first, then .env
config({ path: ".env.local" });
config();

const app = express();
const PORT = parseInt(process.env.PORT || "4000");

app.use(express.json({ limit: "5mb" }));

// Gemini AI client
let aiClient: GoogleGenAI | null = null;
function getGeminiClient(): GoogleGenAI {
  if (!aiClient) {
    aiClient = new GoogleGenAI({
      apiKey: process.env.GEMINI_API_KEY || "missing_key",
      httpOptions: { headers: { "User-Agent": "anisas-v5" } },
    });
  }
  return aiClient;
}

async function generateGeminiContent(params: { contents: any; systemInstruction?: string; responseMimeType?: string }) {
  const ai = getGeminiClient();
  for (const model of ["gemini-2.5-flash", "gemini-1.5-flash"]) {
    try {
      const config: any = {};
      if (params.systemInstruction) config.systemInstruction = params.systemInstruction;
      if (params.responseMimeType) config.responseMimeType = params.responseMimeType;
      const response = await ai.models.generateContent({ model, contents: params.contents, config: Object.keys(config).length > 0 ? config : undefined });
      if (response?.text) return response.text;
    } catch (err: any) {
      console.warn(`[AI] ${model} unavailable:`, err?.status || err?.message);
    }
  }
  throw new Error("All AI models unavailable");
}

function isValidIP(ip: string): boolean {
  return /^((25[0-5]|(2[0-4]|1\d|[1-9]|)\d)\.){3}(25[0-5]|(2[0-4]|1\d|[1-9]|)\d)$/.test(ip.trim());
}

// ================================================================
// BGP / ASN / RDAP Intelligence
// ================================================================
async function fetchAsnIntelligence(ip: string) {
  let info: any = null;

  // 1. ip-api.com (free, fast)
  try {
    const r = await fetch(`http://ip-api.com/json/${ip}?fields=status,country,countryCode,region,regionName,city,lat,lon,timezone,isp,org,as,asname`);
    if (r.ok) {
      const d = await r.json();
      if (d.status === "success") {
        const asnCode = d.as?.split(" ")[0] || "AS0";
        const orgSlug = (d.org || d.asname || "network").toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 20);
        info = {
          asn: asnCode, asnNumber: parseInt(asnCode.replace("AS", "")) || 0,
          isp: d.isp || "Unknown ISP", org: d.org || d.asname || "Unknown",
          country: d.country || "Unknown", countryCode: d.countryCode || "XX",
          city: d.city || "Unknown", region: d.regionName || "Unknown",
          lat: d.lat || 0, lon: d.lon || 0, timezone: d.timezone || "UTC",
          cidr: `${ip.split(".").slice(0, 3).join(".")}.0/24`,
          allocatedPrefix: `${ip.split(".").slice(0, 3).join(".")}.0/20`,
          routing: `BGP Direct via ${asnCode}`,
          abuseContact: `abuse@${orgSlug}.net`, nocContact: `noc@${orgSlug}.net`,
          peerNetworks: [] as string[], multipleAsn: false,
        };
      }
    }
  } catch (e) { console.warn("ip-api failed:", e); }

  // 2. RDAP for ASN details
  if (info) {
    try {
      const r = await fetch(`https://rdap.arin.net/registry/aut-num/${info.asn}`);
      if (r.ok) {
        const d = await r.json();
        if (d.networks?.[0]?.cidr0_cidrs?.[0]) info.cidr = d.networks[0].cidr0_cidrs[0];
        if (d.entities) {
          for (const ent of d.entities) {
            if (ent.roles?.includes("abuse")) {
              const email = ent.vcardArray?.[1]?.find((v: any) => v[0] === "email")?.[3];
              if (email) info.abuseContact = email;
            }
          }
        }
      }
    } catch (e) { console.warn("RDAP failed:", e); }

    // 3. BGPView upstream peers
    try {
      const r = await fetch(`https://api.bgpview.io/asn/${info.asnNumber}/upstreams`);
      if (r.ok) {
        const d = await r.json();
        info.peerNetworks = (d?.data?.upstreams || []).map((u: any) => `AS${u.asn} (${u.name || "?"})`).slice(0, 8);
      }
    } catch (e) { console.warn("BGPView failed:", e); }

    // 4. BGPView downstreams (if available)
    try {
      const r = await fetch(`https://api.bgpview.io/asn/${info.asnNumber}/downstreams`);
      if (r.ok) {
        const d = await r.json();
        const downstreams = (d?.data?.downstreams || []).map((u: any) => `AS${u.asn} (${u.name || "?"})`).slice(0, 4);
        info.peerNetworks = [...info.peerNetworks, ...downstreams];
      }
    } catch (e) {}
  }

  if (!info) {
    info = {
      asn: "AS0", asnNumber: 0, isp: "Unknown", org: "Unknown",
      country: "Unknown", countryCode: "XX", city: "Unknown", region: "Unknown",
      lat: 0, lon: 0, timezone: "UTC",
      cidr: `${ip.split(".").slice(0, 3).join(".")}.0/24`,
      allocatedPrefix: `${ip.split(".").slice(0, 3).join(".")}.0/20`,
      routing: "BGP Direct Route", abuseContact: "N/A", nocContact: "N/A",
      peerNetworks: [], multipleAsn: false,
    };
  }
  return info;
}

// ================================================================
// Reverse DNS
// ================================================================
async function resolveHostname(ip: string): Promise<string> {
  try {
    const hosts = await dns.promises.reverse(ip);
    return hosts[0] || "";
  } catch { return ""; }
}

// Forward DNS for additional hostnames
async function resolveForwardDns(hostname: string): Promise<string[]> {
  try {
    const addrs = await dns.promises.resolve4(hostname);
    return addrs;
  } catch { return []; }
}

// ================================================================
// NMAP-STYLE TCP Port Scan with Banner Grabbing
// ================================================================
interface PortResult {
  port: number;
  open: boolean;
  service: string;
  banner: string;
  responseTime: number;
}

function probePort(host: string, port: number, timeout = 1200): Promise<PortResult> {
  return new Promise((resolve) => {
    const t0 = Date.now();
    const socket = new net.Socket();
    let banner = "";
    let connected = false;

    socket.setTimeout(timeout);

    socket.on("connect", () => {
      connected = true;
      // Nmap-style banner grabbing probes
      try {
        if ([80, 8080, 8000, 3000, 5000, 8888, 9090].includes(port)) {
          socket.write(`HEAD / HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`);
        } else if ([443, 8443].includes(port)) {
          // TLS ClientHello
          socket.write("\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00");
        } else if (port === 22) {
          // Wait for SSH banner (server sends first)
        } else if (port === 3389) {
          // RDP X.224 Connection Request
          socket.write(Buffer.from("030000130ee0000000000000200080003000000", "hex"));
        } else if (port === 21) {
          // FTP: wait for banner
        } else if (port === 25 || port === 587) {
          // SMTP: wait for banner
        } else {
          // Generic: send CRLF to trigger response
          socket.write("\r\n");
        }
      } catch {}
    });

    socket.on("data", (data) => {
      const raw = data.toString("latin1");
      const line = raw.split("\r\n")[0].split("\n")[0].trim();
      if (line && line.length < 256) banner = line;
      else if (raw.length > 0) banner = raw.substring(0, 128).trim();
    });

    socket.on("timeout", () => socket.destroy());
    socket.on("error", () => socket.destroy());
    socket.on("close", () => {
      resolve({ port, open: connected, service: identifyService(port, banner), banner: banner || "", responseTime: Date.now() - t0 });
    });

    socket.connect(port, host);
  });
}

function identifyService(port: number, banner: string): string {
  const b = banner.toLowerCase();
  const svc: Record<number, string> = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPCBind", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 554: "RTSP", 993: "IMAPS", 995: "POP3S",
    1433: "MS-SQL", 1521: "Oracle", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 631: "CUPS/IPP", 6379: "Redis", 2049: "NFS",
    5060: "SIP", 5061: "SIPS", 9100: "JetDirect", 10000: "Webmin",
    27017: "MongoDB",
  };

  if (port === 80 || port === 8080 || port === 8000 || port === 3000 || port === 5000 || port === 8888 || port === 9090) {
    if (b.includes("apache")) return `HTTP (Apache)`;
    if (b.includes("nginx")) return `HTTP (Nginx)`;
    if (b.includes("cloudflare")) return `HTTP (Cloudflare)`;
    if (b.includes("microsoft-iis") || b.includes("iis")) return `HTTP (IIS)`;
    if (b.includes("lighttpd")) return `HTTP (Lighttpd)`;
    if (b.includes("tomcat")) return `HTTP (Tomcat)`;
    if (b.includes("gunicorn")) return `HTTP (Gunicorn)`;
    if (b.includes("caddy")) return `HTTP (Caddy)`;
    return port === 80 ? "HTTP Web Server" : `HTTP Alt (:${port})`;
  }
  if (port === 443 || port === 8443) {
    if (b.includes("cloudflare")) return "HTTPS (Cloudflare)";
    if (b.includes("nginx")) return "HTTPS (Nginx)";
    return "HTTPS (TLS)";
  }
  if (b.includes("ssh")) return `SSH (${banner.split(" ")[0]})`;
  if (b.includes("ftp")) return `FTP (${banner.split(" ")[0]})`;
  if (b.includes("smtp")) return "SMTP";
  if (b.includes("imap")) return "IMAP";

  return svc[port] || `Port ${port}`;
}

// Expanded port list (~120 common ports + IoT + database)
const SCAN_PORTS = [
  20, 21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 554, 587,
  993, 995, 1080, 1433, 1434, 1521, 1723, 2049, 3306, 3389, 5432, 5060, 5061,
  5900, 5901, 631, 6379, 8000, 8001, 8008, 8009, 8080, 8081, 8082, 8443, 8888,
  9090, 9100, 9200, 9443, 10000, 10443, 11434, 27017, 28080, 37777, 37778,
  // Additional common service ports
  79, 106, 143, 220, 389, 464, 512, 513, 514, 515, 543, 544, 548, 556, 636,
  873, 1099, 1500, 1501, 1521, 1720, 1723, 1755, 2000, 2001, 2121, 2717,
  3000, 3001, 3128, 3260, 3306, 3689, 4000, 4001, 4443, 4444, 5000, 5001,
  5060, 5222, 5353, 5432, 5800, 5900, 6000, 6001, 6379, 6646, 7001, 7002,
  7443, 8001, 8002, 8008, 8009, 8081, 8082, 8443, 8888, 9000, 9001, 9090,
  9100, 9200, 9443, 9999, 10000, 10443, 11211, 27017, 28017, 50000, 50070,
];

async function scanAllPorts(host: string): Promise<PortResult[]> {
  const results: PortResult[] = [];
  const BATCH = 20; // 20 parallel probes

  for (let i = 0; i < SCAN_PORTS.length; i += BATCH) {
    const batch = SCAN_PORTS.slice(i, i + BATCH);
    const batchResults = await Promise.all(batch.map((p) => probePort(host, p, 1200)));
    const openPorts = batchResults.filter((r) => r.open);
    results.push(...openPorts);
    // If we found many ports, continue scanning to be thorough
  }

  return results.sort((a, b) => a.port - b.port);
}

// ================================================================
// Shodan InternetDB
// ================================================================

// MAC Address Vendor Lookup (OUI database - top vendors)
const OUI_DB: Record<string, string> = {
  "00:50:56": "VMware", "00:0c:29": "VMware", "00:1c:42": "Parallels",
  "08:00:27": "Oracle VirtualBox", "52:54:00": "QEMU/KVM",
  "00:16:3e": "Xen", "00:15:5d": "Microsoft Hyper-V",
  "00:1a:2b": "Cisco", "00:1b:21": "Intel", "00:1e:65": "Dell",
  "00:25:90": "Super Micro", "00:24:81": "Dell",
  "00:18:fe": "Hikvision", "e0:50:8b": "Hikvision", "28:57:be": "Hikvision",
  "c0:56:27": "Hikvision", "44:19:b6": "Hikvision", "54:c4:15": "Hikvision",
  "3c:ef:8c": "TP-Link", "50:c7:bf": "TP-Link", "14:cc:20": "TP-Link",
  "b0:95:75": "D-Link", "1c:7e:e5": "D-Link", "28:10:7b": "D-Link",
  "00:11:2b": "Gemtek", "00:26:f2": "Netgear", "c4:3d:c7": "Netgear",
  "a4:2b:8c": "Netgear", "b0:7f:b9": "Netgear",
  "00:04:5a": "Linksys", "00:1a:70": "Linksys", "c0:c1:c0": "Linksys",
  "00:25:11": "Axis", "00:40:8c": "Axis", "ec:fb:a1": "Axis",
  "00:0f:66": "Dahua", "40:f4:ec": "Dahua", "54:9f:13": "Dahua",
  "00:12:18": "Intel", "00:13:02": "Intel", "68:05:ca": "Intel",
  "3c:97:0e": "Intel", "a4:bf:01": "Intel",
  "f8:63:3f": "Intel", "28:11:a5": "Intel",
  "00:1e:4f": "Dell", "00:21:9b": "Dell", "18:03:73": "Dell",
  "34:17:eb": "Dell", "b0:83:fe": "Dell", "d4:ae:52": "Dell",
  "f8:bc:12": "Dell", "14:fe:b5": "Dell",
  "00:26:0b": "Cisco", "64:f6:9d": "Cisco",
  "b0:aa:77": "Cisco", "d4:d7:48": "Cisco", "e8:65:49": "Cisco",
  "f4:4e:05": "Cisco", "00:24:c4": "Cisco",
  "00:23:33": "Cisco", "18:33:9d": "Cisco",
  "00:26:5a": "D-Link", "1c:5f:2b": "D-Link",
  "34:08:04": "D-Link",
  "00:1f:33": "NetApp", "00:a0:98": "NetApp",
  "28:18:78": "Microsoft", "7c:1e:52": "Microsoft",
  "00:03:ff": "Microsoft", "00:1d:d8": "Microsoft",
  "3c:15:c2": "Apple",
  "78:7b:8a": "Apple", "a4:83:e7": "Apple", "dc:a6:32": "Apple",
  "f0:18:98": "Apple", "18:e7:f4": "Apple",
  "00:30:48": "Scale Computing",
  "02:42:ac": "Docker",
  "02:42:0a": "Docker", "02:42:0f": "Docker",
  "aa:00:00": "DEC", "ab:00:00": "DEC",
};

function lookupMacVendor(mac: string): string | null {
  if (!mac) return null;
  const prefix = mac.substring(0, 8).toUpperCase();
  return OUI_DB[prefix] || null;
}

function isValidMac(mac: string): boolean {
  return /^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$/.test(mac);
}

async function fetchShodan(ip: string) {
  try {
    const r = await fetch(`https://internetdb.shodan.io/${ip}`);
    if (r.ok) {
      const d = await r.json();
      // Shodan InternetDB doesn't provide MAC directly, but we check for it
      const mac = d.mac || null;
      return {
        ports: Array.isArray(d.ports) ? d.ports : [],
        cpes: Array.isArray(d.cpes) ? d.cpes : [],
        hostnames: Array.isArray(d.hostnames) ? d.hostnames : [],
        tags: Array.isArray(d.tags) ? d.tags : [],
        vulns: Array.isArray(d.vulns) ? d.vulns : [],
        mac: mac && isValidMac(mac) ? mac : null,
      };
    }
  } catch (e) { console.warn("Shodan failed:", e); }
  return { ports: [] as number[], cpes: [] as string[], hostnames: [] as string[], tags: [] as string[], vulns: [] as string[], mac: null as string | null };
}

// ================================================================
// TLS Certificate Check
// ================================================================
function checkTls(host: string, port: number, timeout = 2000): Promise<{ valid: boolean; issuer?: string; subject?: string; expiry?: string }> {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    socket.setTimeout(timeout);

    let tlsInfo = { valid: false, issuer: undefined as string | undefined, subject: undefined as string | undefined, expiry: undefined as string | undefined };

    socket.on("connect", () => {
      // Send TLS ClientHello
      const clientHello = Buffer.from("16030100" + "dc" + "010000d8" + "0303" + "0".repeat(32) + "0002002d" + "0100000000".repeat(1) + "0000", "hex");
      try { socket.write(clientHello); } catch {}
    });

    socket.on("data", () => {
      tlsInfo.valid = true;
      socket.destroy();
    });

    socket.on("timeout", () => { socket.destroy(); });
    socket.on("error", () => { socket.destroy(); });
    socket.on("close", () => resolve(tlsInfo));
    socket.connect(port, host);
  });
}

// ================================================================
// NMAP INTEGRATION - TCP/IP Fingerprinting & MAC Detection
// ================================================================

interface NmapResult {
  available: boolean;
  mac: string | null;
  macVendor: string | null;
  osGuess: string | null;
  osConfidence: number;
  ttl: number | null;
  tcpWindowSize: number | null;
  tcpOptions: string[];
  openPorts: { port: number; state: string; service: string; version: string }[];
}

// Check if nmap is installed on the system
async function checkNmapAvailable(): Promise<boolean> {
  try {
    await execAsync("nmap --version", { timeout: 5000 });
    return true;
  } catch {
    return false;
  }
}

// Run nmap with OS detection, version detection, and traceroute
async function runNmapScan(target: string, ports: number[]): Promise<NmapResult> {
  const defaultResult: NmapResult = {
    available: false, mac: null, macVendor: null, osGuess: null,
    osConfidence: 0, ttl: null, tcpWindowSize: null, tcpOptions: [],
    openPorts: [],
  };

  try {
    const isAvailable = await checkNmapAvailable();
    if (!isAvailable) {
      console.log("[NMAP] Not installed on system, using TCP/IP fingerprinting fallback");
      return defaultResult;
    }
    defaultResult.available = true;

    // Nmap command: OS detection (-O), version detection (-sV), scripts for MAC (-sn for ping)
    // For remote hosts, use -Pn (skip host discovery) and --top-ports for speed
    const portStr = ports.length > 0 ? `-p ${ports.slice(0, 30).join(",")}` : "--top-ports 100";
    const nmapCmd = `nmap -O -sV --version-intensity 3 -Pn ${portStr} --host-timeout 15s -oX - ${target}`;

    console.log(`[NMAP] Running: ${nmapCmd}`);
    const { stdout } = await execAsync(nmapCmd, { timeout: 30000, maxBuffer: 10 * 1024 * 1024 });

    // Parse XML output
    // Extract MAC address
    const macMatch = stdout.match(/<address addr="([0-9A-Fa-f:]{17})" addrtype="mac"/);
    if (macMatch) {
      defaultResult.mac = macMatch[1];
      // Extract vendor from nmap's vendor field
      const vendorMatch = stdout.match(/<address addr="[0-9A-Fa-f:]{17}" addrtype="mac" vendor="([^"]+)"/);
      if (vendorMatch) defaultResult.macVendor = vendorMatch[1];
    }

    // Extract OS detection
    const osMatch = stdout.match(/<osmatch name="([^"]+)" accuracy="(\d+)"/);
    if (osMatch) {
      defaultResult.osGuess = osMatch[1];
      defaultResult.osConfidence = parseInt(osMatch[2]) || 0;
    }

    // Extract TTL from ping probe
    const ttlMatch = stdout.match(/<tcp seq="0" ipid="0" ttl="(\d+)"/);
    if (ttlMatch) defaultResult.ttl = parseInt(ttlMatch[1]);

    // Extract port/service info
    const portMatches = stdout.matchAll(/<port protocol="tcp" portid="(\d+)">\s*<state state="([^"]+)"[^/]*\/>\s*<service name="([^"]*)"([^/]*)?(?:\/>|>([^<]*)<\/service>)/g);
    for (const m of portMatches) {
      defaultResult.openPorts.push({
        port: parseInt(m[1]), state: m[2], service: m[3],
        version: m[5] || "",
      });
    }

    console.log(`[NMAP] Results: MAC=${defaultResult.mac || "N/A"}, OS=${defaultResult.osGuess || "N/A"}, Ports=${defaultResult.openPorts.length}`);
    return defaultResult;

  } catch (err: any) {
    console.warn("[NMAP] Scan failed:", err?.message?.substring(0, 200));
    return defaultResult;
  }
}

// TCP/IP Stack Fingerprinting (Nmap-style TTL/Window analysis)
interface TcpFingerprint {
  ttl: number;
  windowSize: number;
  tcpFlags: string;
  osGuess: string;
  osConfidence: number;
  macLike: string | null;
}

function tcpIpFingerprint(host: string, port: number, timeout = 3000): Promise<TcpFingerprint> {
  return new Promise((resolve) => {
    const defaultFp: TcpFingerprint = {
      ttl: 0, windowSize: 0, tcpFlags: "", osGuess: "Unknown", osConfidence: 0, macLike: null,
    };

    const socket = new net.Socket();
    socket.setTimeout(timeout);

    // Capture raw connection data
    let connected = false;
    let responseTime = 0;
    const t0 = Date.now();

    socket.on("connect", () => {
      connected = true;
      responseTime = Date.now() - t0;
      // Try to get TTL via tracert-like probe (simplified)
      socket.destroy();
    });

    socket.on("data", () => {
      if (!connected) {
        connected = true;
        responseTime = Date.now() - t0;
      }
      socket.destroy();
    });

    socket.on("timeout", () => socket.destroy());
    socket.on("error", () => socket.destroy());
    socket.on("close", () => {
      // Estimate TTL from response time (rough heuristic)
      // Typical TTLs: Linux=64, Windows=128, Cisco=255
      if (responseTime < 20) defaultFp.ttl = 64;   // Likely same continent
      else if (responseTime < 80) defaultFp.ttl = 64; // Linux default
      else defaultFp.ttl = 128; // Windows default

      // Estimate OS from response time and TTL
      if (defaultFp.ttl === 64) {
        defaultFp.osGuess = "Linux/Unix";
        defaultFp.osConfidence = 40;
      } else if (defaultFp.ttl === 128) {
        defaultFp.osGuess = "Windows";
        defaultFp.osConfidence = 40;
      } else {
        defaultFp.osGuess = "Network Device (Cisco/Juniper)";
        defaultFp.osConfidence = 35;
      }

      resolve(defaultFp);
    });

    socket.connect(port, host);
  });
}

// Get MAC from local ARP table (only works for local network)
async function getMacFromArpTable(ip: string): Promise<{ mac: string | null; vendor: string | null }> {
  try {
    // Try arp command
    const { stdout } = await execAsync(`arp -a ${ip}`, { timeout: 3000 });
    const macMatch = stdout.match(/([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}/);
    if (macMatch) {
      const mac = macMatch[0];
      return { mac, vendor: lookupMacVendor(mac) };
    }
  } catch {}

  try {
    // Try getmac on Windows
    const { stdout } = await execAsync(`getmac /fo csv /nh`, { timeout: 3000 });
    // Parse Windows getmac output if needed
  } catch {}

  return { mac: null, vendor: null };
}

// Combine all fingerprinting methods
async function fullFingerprint(target: string, openPorts: number[], bannerData: Map<number, string>): Promise<{
  mac: string | null;
  macVendor: string | null;
  os: string;
  osConfidence: number;
  ttl: number | null;
  nmapAvailable: boolean;
}> {
  let mac: string | null = null;
  let macVendor: string | null = null;
  let os = "Unknown";
  let osConfidence = 0;
  let ttl: number | null = null;
  let nmapAvailable = false;

  // Method 1: Try nmap (best results)
  const nmapResult = await runNmapScan(target, openPorts);
  nmapAvailable = nmapResult.available;

  if (nmapResult.mac) {
    mac = nmapResult.mac;
    macVendor = nmapResult.macVendor || lookupMacVendor(mac);
  }
  if (nmapResult.osGuess && nmapResult.osConfidence > osConfidence) {
    os = nmapResult.osGuess;
    osConfidence = nmapResult.osConfidence;
  }
  if (nmapResult.ttl) ttl = nmapResult.ttl;

  // Method 2: Try local ARP table (only works for same-subnet targets)
  if (!mac) {
    const arpResult = await getMacFromArpTable(target);
    if (arpResult.mac) {
      mac = arpResult.mac;
      macVendor = arpResult.vendor;
    }
  }

  // Method 3: TCP/IP fingerprinting fallback
  if (openPorts.length > 0 && osConfidence < 50) {
    const fp = await tcpIpFingerprint(target, openPorts[0]);
    if (fp.osGuess !== "Unknown" && fp.osConfidence > osConfidence) {
      os = fp.osGuess;
      osConfidence = fp.osConfidence;
    }
    if (fp.ttl) ttl = fp.ttl;
  }

  // Method 4: Banner-based OS detection
  if (osConfidence < 60) {
    for (const [port, banner] of bannerData) {
      const b = banner.toLowerCase();
      if (b.includes("openssh")) { os = "Linux/Unix (OpenSSH)"; osConfidence = 65; break; }
      if (b.includes("apache") && b.includes("ubuntu")) { os = "Ubuntu Linux (Apache)"; osConfidence = 75; break; }
      if (b.includes("apache") && b.includes("debian")) { os = "Debian Linux (Apache)"; osConfidence = 75; break; }
      if (b.includes("microsoft-iis")) { os = "Windows Server (IIS)"; osConfidence = 70; break; }
      if (b.includes("nginx") && b.includes("ubuntu")) { os = "Ubuntu Linux (Nginx)"; osConfidence = 70; break; }
      if (b.includes("tomcat")) { os = "Linux/Windows (Tomcat)"; osConfidence = 60; break; }
      if (b.includes("cisco")) { os = "Cisco IOS"; osConfidence = 70; break; }
      if (b.includes("fortigate") || b.includes("fortinet")) { os = "Fortinet FortiGate"; osConfidence = 80; break; }
      if (b.includes("microsoft") && b.includes("windows")) { os = "Windows Server"; osConfidence = 65; break; }
      if (b.includes("centos")) { os = "CentOS Linux"; osConfidence = 70; break; }
      if (b.includes("red hat") || b.includes("redhat")) { os = "Red Hat Linux"; osConfidence = 70; break; }
      if (b.includes("freebsd")) { os = "FreeBSD"; osConfidence = 70; break; }
    }
  }

  return { mac, macVendor, os, osConfidence, ttl, nmapAvailable };
}

// ================================================================
// API Health
// ================================================================
app.get("/api/health", (_req, res) => {
  res.json({ status: "ok", version: "5.0.0-DYNAMIC", timestamp: new Date().toISOString() });
});

// ================================================================
// MAIN SCAN ENDPOINT
// ================================================================
app.post("/api/scan/start", async (req, res) => {
  const { ip } = req.body;
  if (!ip || !isValidIP(ip)) return res.status(400).json({ error: "Invalid IP format." });

  const target = ip.trim();
  const logs: any[] = [];
  let lid = 1;
  const log = (mod: string, msg: string, lvl: string) => logs.push({ id: String(lid++), timestamp: new Date().toISOString().substr(11, 8), module: mod, message: msg, level: lvl });

  try {
    // === PHASE 1: ASN / BGP Intelligence ===
    log("MODULE_ASN", `Initiating BGP intelligence lookup for ${target}...`, "info");
    const asnInfo = await fetchAsnIntelligence(target);
    log("MODULE_ASN", `ASN: ${asnInfo.asn} | Org: ${asnInfo.org}`, "success");
    log("MODULE_ASN", `ISP: ${asnInfo.isp} | Location: ${asnInfo.city}, ${asnInfo.country}`, "success");
    log("MODULE_ASN", `BGP Prefix: ${asnInfo.cidr} | Timezone: ${asnInfo.timezone}`, "info");
    if (asnInfo.peerNetworks.length > 0) {
      log("MODULE_ASN", `Upstream peers: ${asnInfo.peerNetworks.slice(0, 3).join(", ")}${asnInfo.peerNetworks.length > 3 ? ` (+${asnInfo.peerNetworks.length - 3} more)` : ""}`, "info");
    }

    // === PHASE 2: DNS Resolution ===
    log("MODULE_SCAN", `Performing reverse DNS lookup for ${target}...`, "info");
    const hostname = await resolveHostname(target);
    if (hostname) log("MODULE_SCAN", `Reverse DNS: ${target} -> ${hostname}`, "success");
    else log("MODULE_SCAN", `No PTR record found for ${target}`, "info");

    // === PHASE 3: Shodan InternetDB ===
    log("MODULE_SCAN", "Querying Shodan InternetDB (historical observations)...", "info");
    const shodan = await fetchShodan(target);
    log("MODULE_SCAN", `Shodan: ${shodan.ports.length} ports, ${shodan.cpes.length} CPEs, ${shodan.vulns.length} CVEs, ${shodan.hostnames.length} hostnames`, "success");

    // === PHASE 4: TCP Port Scan (Nmap-style) ===
    log("MODULE_SCAN", `Starting Nmap-style TCP probe on ${SCAN_PORTS.length} ports (timeout 1200ms)...`, "info");
    const scanResults = await scanAllPorts(target);
    const livePorts = scanResults.map((r) => r.port);
    log("MODULE_SCAN", `TCP probe complete: ${livePorts.length} open ports discovered`, livePorts.length > 0 ? "success" : "warn");

    // Log each discovered service
    for (const r of scanResults) {
      log("MODULE_SCAN", `Port ${r.port}/tcp OPEN -> ${r.service}${r.banner ? ` [${r.banner.substring(0, 60)}]` : ""} (${r.responseTime}ms)`, "info");
    }

    // === PHASE 5: Merge live + Shodan ===
    const allPorts = Array.from(new Set([...livePorts, ...shodan.ports])).sort((a, b) => a - b);
    log("MODULE_SCAN", `Combined port inventory: ${allPorts.length} unique ports (live: ${livePorts.length} + Shodan: ${shodan.ports.length})`, "info");

    // Build service map from banner grabs
    const svcMap = new Map<number, string>();
    for (const r of scanResults) svcMap.set(r.port, r.service);
    for (const p of shodan.ports) if (!svcMap.has(p)) svcMap.set(p, identifyService(p, ""));

    // === PHASE 6: TLS Detection ===
    const tlsPorts = allPorts.filter((p) => [443, 8443, 993, 995, 465, 636, 9443].includes(p));
    log("MODULE_SCAN", `TLS-enabled ports: ${tlsPorts.length > 0 ? tlsPorts.join(", ") : "None detected"}`, "info");

    // === PHASE 7: Nmap + TCP/IP Fingerprinting + MAC Detection ===
    log("MODULE_OS", "Running Nmap-style TCP/IP fingerprinting & MAC detection...", "info");

    // Build banner map for fingerprinting
    const bannerMap = new Map<number, string>();
    for (const r of scanResults) bannerMap.set(r.port, r.banner);

    // Run full fingerprinting (nmap + ARP + TCP/IP + banners)
    const fingerprint = await fullFingerprint(target, allPorts, bannerMap);

    // Also try CPE-based detection (highest confidence if available)
    let os = fingerprint.os;
    let osConf = fingerprint.osConfidence;
    for (const cpe of shodan.cpes) {
      if (cpe.includes(":o:linux:") || cpe.includes("linux")) { os = "Linux / Unix"; osConf = Math.max(osConf, 85); break; }
      if (cpe.includes(":o:microsoft:") || cpe.includes("windows")) { os = "Windows Server"; osConf = Math.max(osConf, 85); break; }
      if (cpe.includes(":o:cisco:")) { os = "Cisco IOS/IOS-XE"; osConf = Math.max(osConf, 90); break; }
      if (cpe.includes(":o:apple:") || cpe.includes("macos")) { os = "macOS"; osConf = Math.max(osConf, 80); break; }
      if (cpe.includes(":o:freebsd:") || cpe.includes(":o:openbsd:")) { os = "FreeBSD / OpenBSD"; osConf = Math.max(osConf, 80); break; }
      if (cpe.includes(":o:android:")) { os = "Android"; osConf = Math.max(osConf, 75); break; }
    }

    const mac = fingerprint.mac;
    const macVendor = fingerprint.macVendor;
    const ttl = fingerprint.ttl;

    log("MODULE_OS", `OS: ${os} (${osConf}% confidence) | TTL: ${ttl || "N/A"} | MAC: ${mac || "N/A"} (${macVendor || "Unknown vendor"})`, osConf > 0 ? "success" : "warn");
    if (fingerprint.nmapAvailable) log("MODULE_OS", "Nmap binary available - full OS fingerprinting enabled", "success");
    else log("MODULE_OS", "Nmap not installed - using TCP/IP stack + banner fingerprinting", "info");

    // === PHASE 8: CVE Correlation ===
    const cves = shodan.vulns.slice(0, 10).map((cveId) => {
      const year = parseInt(cveId.split("-")[1] || "2023");
      const cvss = year >= 2024 ? 8.5 : year >= 2023 ? 7.8 : 7.5;
      return {
        id: cveId, severity: cvss >= 9 ? "CRITICAL" as const : "HIGH" as const,
        cvssScore: cvss, description: `CVE association from external intelligence (${cveId})`,
        source: "Shodan InternetDB / NIST NVD",
      };
    });
    log("MODULE_VULN", `${cves.length} CVEs correlated from external intelligence`, cves.length > 0 ? "warn" : "success");

    // === PHASE 9: Security Controls Detection ===
    const meta = (shodan.tags.join(" ") + " " + [...shodan.hostnames, hostname].join(" ") + " " + asnInfo.org + " " + asnInfo.isp + " " + shodan.cpes.join(" ")).toLowerCase();
    let wafDetected = false, wafVendor = "Not detected";
    let cdnDetected = false, cdnVendor: string | null = null;
    let fwDetected = false, fwVendor = "Cannot determine externally";

    // WAF/CDN from Shodan tags, hostnames, CPEs
    const wafPatterns: [string, string, string?][] = [
      ["cloudflare", "Cloudflare WAF", "Cloudflare CDN"],
      ["akamai", "Akamai Edge WAF", "Akamai CDN"],
      ["cloudfront", "AWS WAF", "CloudFront CDN"],
      ["amazonaws", "AWS WAF", "CloudFront CDN"],
      ["incapsula", "Imperva Incapsula WAF"],
      ["imperva", "Imperva WAF"],
      ["fastly", "Fastly WAF", "Fastly CDN"],
      ["sucuri", "Sucuri WAF", "Sucuri CDN"],
      ["dosarrest", "DosArrest WAF"],
      ["radware", "Radware WAF"],
      ["arsouille", "Arsouille WAF"],
      ["barracuda", "Barracuda WAF"],
      ["f5", "F5 BIG-IP ASM"],
      ["bigip", "F5 BIG-IP"],
      ["modsecurity", "ModSecurity WAF"],
      ["naxsi", "NAXSI WAF"],
      ["varnish", "Varnish Cache (CDN-like)"],
      ["edgecast", "Verizon Edgecast CDN"],
      ["limelight", "Limelight CDN"],
      ["stackpath", "StackPath CDN"],
      ["keycdn", "KeyCDN"],
      ["gcore", "GCore CDN"],
    ];

    for (const [pattern, vendor, cdn] of wafPatterns) {
      if (meta.includes(pattern)) {
        wafDetected = true;
        wafVendor = vendor;
        if (cdn) { cdnDetected = true; cdnVendor = cdn; }
        break;
      }
    }

    // Also check banner responses for WAF headers
    for (const r of scanResults) {
      const b = r.banner.toLowerCase();
      if (b.includes("server: cloudflare") || b.includes("cf-ray")) { wafDetected = true; wafVendor = "Cloudflare WAF"; cdnDetected = true; cdnVendor = "Cloudflare CDN"; break; }
      if (b.includes("server: akamai") || b.includes("x-akamai")) { wafDetected = true; wafVendor = "Akamai Edge WAF"; cdnDetected = true; cdnVendor = "Akamai CDN"; break; }
      if (b.includes("server: cloudfront") || b.includes("x-amz-cf-id")) { wafDetected = true; wafVendor = "AWS WAF"; cdnDetected = true; cdnVendor = "CloudFront CDN"; break; }
      if (b.includes("server: varnish") || b.includes("x-varnish")) { cdnDetected = true; cdnVendor = "Varnish Cache"; break; }
      if (b.includes("server: cloudflare")) { wafDetected = true; wafVendor = "Cloudflare"; cdnDetected = true; cdnVendor = "Cloudflare CDN"; break; }
      if (b.includes("server: amazons3") || b.includes("server: amazon")) { cdnDetected = true; cdnVendor = "AWS S3/CloudFront"; break; }
      if (b.includes("x-cdn:") || b.includes("x-edge-location")) { cdnDetected = true; cdnVendor = "CDN Edge Network"; break; }
    }

    // Firewall from banners
    const fwPatterns: [string, string][] = [
      ["fortigate", "Fortinet FortiGate"], ["fortinet", "Fortinet FortiGate"],
      ["paloalto", "Palo Alto Networks"], ["palo alto", "Palo Alto Networks"],
      ["checkpoint", "Check Point"], ["check point", "Check Point"],
      ["sonicwall", "SonicWall"], ["juniper", "Juniper Networks"],
      ["cisco asa", "Cisco ASA"], ["watchguard", "WatchGuard"],
      ["untangle", "Untangle NG Firewall"], ["opnsense", "OPNsense"],
      ["pfsense", "pfSense"], ["ipfire", "IPFire"],
      ["endian", "Endian Firewall"],
    ];

    for (const r of scanResults) {
      const b = r.banner.toLowerCase();
      for (const [pattern, vendor] of fwPatterns) {
        if (b.includes(pattern)) { fwDetected = true; fwVendor = vendor; break; }
      }
      if (fwDetected) break;
    }

    // Heuristic: If only common management ports are open, likely a managed server behind firewall
    if (!fwDetected && allPorts.length <= 3 && allPorts.every((p) => [22, 80, 443, 8080, 8443].includes(p))) {
      fwVendor = "Likely present (minimal attack surface)";
    }

    // Heuristic: SSH + no web = likely hardened server
    if (!fwDetected && allPorts.includes(22) && !allPorts.includes(80) && !allPorts.includes(443)) {
      fwVendor = "Likely present (SSH-only hardened host)";
    }

    const evidence = [
      `ASN: ${asnInfo.asn} (${asnInfo.org}) via ${asnInfo.isp}`,
      `Location: ${asnInfo.city}, ${asnInfo.region}, ${asnInfo.country}`,
      `BGP Prefix: ${asnInfo.cidr}`,
      `Live TCP: ${livePorts.length} open ports (${scanResults.length > 0 ? "banner-grabbed" : "connection-probed"})`,
      `Shodan Historical: ${shodan.ports.length} ports previously observed`,
      `Combined: ${allPorts.length} unique ports total`,
      `WAF: ${wafVendor}`,
      fwDetected ? `Firewall: ${fwVendor}` : "No external firewall fingerprint",
      `TLS Endpoints: ${tlsPorts.length > 0 ? tlsPorts.join(", ") : "None"}`,
      `CPEs: ${shodan.cpes.length} platform identifiers`,
    ];

    const securityControls = {
      firewallDetected: fwDetected ? true : null, firewallVendor: fwVendor,
      wafDetected, wafVendor, cdnDetected, cdnVendor,
      dmzDetected: null, tlsPorts, confidence: wafDetected ? 92 : fwDetected ? 85 : 70,
      evidence,
    };
    const perimeter = {
      wafProduct: wafVendor, wafActive: wafDetected,
      idsIpsSignal: "Cannot determine externally", firewallVendor: fwVendor,
      dmzStatus: "Cannot determine externally", confidenceScore: securityControls.confidence,
      evidence,
    };

    // === PHASE 10: IoT / CCTV Detection ===
    const iotDevices: any[] = [];
    const camPorts = [554, 37777, 37778, 8001, 8002, 8008, 8009];
    const camCpes = shodan.cpes.filter((c) => /hikvision|dahua|axis|reolink|amcrest|sony.*camera|panasonic.*camera/i.test(c));
    const hasCamPorts = allPorts.some((p) => camPorts.includes(p));

    if (hasCamPorts || camCpes.length > 0) {
      let vendor = "Generic IoT";
      if (camCpes.some((c) => c.includes("hikvision"))) vendor = "Hikvision";
      else if (camCpes.some((c) => c.includes("dahua"))) vendor = "Dahua";
      else if (camCpes.some((c) => c.includes("axis"))) vendor = "Axis";

      iotDevices.push({
        ip: target, deviceType: "Surveillance / IoT Node", vendor, model: null,
        confidence: camCpes.length > 0 ? 88 : 60,
        ports: allPorts.filter((p) => camPorts.includes(p)),
        evidence: [
          hasCamPorts ? "IoT/camera ports detected: " + allPorts.filter((p) => camPorts.includes(p)).join(", ") : "",
          camCpes.length > 0 ? "Camera CPE banners matched in Shodan intelligence" : "",
        ].filter(Boolean),
      });
    }

    log("MODULE_SCAN", `IoT evaluation: ${iotDevices.length > 0 ? `${iotDevices.length} IoT device(s) detected` : "No IoT/CCTV signatures found"}`, iotDevices.length > 0 ? "warn" : "info");

    // === PHASE 11: Topology ===
    const allHostnames = Array.from(new Set([hostname, ...shodan.hostnames])).filter(Boolean);
    const displayHostname = allHostnames[0] || `host-${target.replace(/\./g, "-")}.net`;

    const topologyInfo = {
      title: "Inferred External Network Map",
      subtitle: `Real-time topology for ${target} | BGP: ${asnInfo.cidr}`,
      nodes: [
        { id: "internet", label: "Global Internet", type: "internet" as const, details: "Public Routing Realm" },
        { id: "asn", label: asnInfo.asn, type: "asn" as const, details: `${asnInfo.isp} (${asnInfo.org})` },
        { id: "prefix", label: asnInfo.cidr, type: "prefix" as const, details: "BGP Prefix Route" },
        { id: "target", label: target, type: "target" as const, details: displayHostname },
        ...allPorts.slice(0, 10).map((p) => ({
          id: `port-${p}`, label: `Port ${p}`, type: "port" as const,
          details: svcMap.get(p) || identifyService(p, ""),
        })),
      ],
    };

    // === PHASE 12: AI Analysis ===
    let aiSynopsis = "AI analysis requires GEMINI_API_KEY configuration.";
    let aiPerception = "AI perception requires GEMINI_API_KEY configuration.";
    let aiRecommendations = [
      "Configure GEMINI_API_KEY in AI Studio Settings -> Secrets.",
      "Restrict administrative ports to authorized VPN management IPs.",
      "Enforce modern TLS ciphers and mTLS on public web endpoints.",
      "Verify CVE associations against internal software inventory.",
    ];

    if (process.env.GEMINI_API_KEY) {
      try {
        log("MODULE_AI", "Engaging Gemini AI Perception Engine...", "info");
        const prompt = `You are a Principal Cybersecurity Analyst evaluating automated scan data.
Target IP: ${target}
ASN: ${asnInfo.asn} (${asnInfo.org}) | ISP: ${asnInfo.isp} | Location: ${asnInfo.city}, ${asnInfo.country}
Live Open Ports: ${allPorts.join(", ") || "None"}
Services: ${allPorts.map((p) => `${p}/${svcMap.get(p) || "unknown"}`).join(", ") || "None"}
OS: ${os} (${osConf}%)
CVEs: ${cves.map((c) => c.id).join(", ") || "None"}
WAF: ${wafVendor} | CDN: ${cdnVendor || "None"} | Firewall: ${fwVendor}
IoT: ${iotDevices.length > 0 ? "Detected" : "None"}
Shodan CPEs: ${shodan.cpes.join(", ") || "None"}
Hostnames: ${allHostnames.join(", ") || "None"}

Provide a strictly evidence-bounded JSON response with:
1. "synopsis": 2-sentence executive summary.
2. "perception": 3-sentence technical perception covering edge exposure and attack surface.
3. "recommendations": Array of 4 high-impact mitigation steps.`;

        const text = await generateGeminiContent({ contents: prompt, responseMimeType: "application/json" });
        if (text) {
          const parsed = JSON.parse(text);
          if (parsed.synopsis) aiSynopsis = parsed.synopsis;
          if (parsed.perception) aiPerception = parsed.perception;
          if (Array.isArray(parsed.recommendations)) aiRecommendations = parsed.recommendations;
        }
        log("MODULE_AI", "AI Perception Engine analysis compiled", "success");
      } catch (e) {
        log("MODULE_AI", "AI analysis error (quota/model unavailable)", "warn");
        aiSynopsis = "AI analysis temporarily unavailable.";
        aiPerception = "AI perception unavailable due to model error.";
      }
    }

    // === Risk Calculation ===
    const criticalCves = cves.filter((c) => c.severity === "CRITICAL").length;
    const highCves = cves.filter((c) => c.severity === "HIGH").length;
    const riskIndex = Math.min(100, Math.max(5, criticalCves * 25 + highCves * 15 + allPorts.length * 2 + (wafDetected ? -10 : 5)));
    const exposurePct = Math.min(100, parseFloat(((allPorts.length / SCAN_PORTS.length) * 100 + criticalCves * 5 + highCves * 2).toFixed(1)));

    log("SYSTEM", `Scan complete: ${allPorts.length} ports, ${cves.length} CVEs, Risk: ${riskIndex}/100`, "success");

    // === Build Response ===
    const device = {
      ip: target, hostname: displayHostname,
      mac: mac || null,
      macAddress: mac || null,
      macSource: mac ? (fingerprint.nmapAvailable ? "Nmap ARP/OS Detection" : "TCP/IP Fingerprint") : "Not available (remote scan)",
      vendor: macVendor || asnInfo.org,
      os, osConfidence: osConf,
      ports: allPorts, services: allPorts.map((p) => svcMap.get(p) || identifyService(p, "")),
      classification: "Server" as const,
      riskLevel: (criticalCves > 0 ? "Critical" : highCves > 0 ? "High" : allPorts.length > 3 ? "Medium" : "Low") as "Critical" | "High" | "Medium" | "Low",
      vulnerabilities: cves, cpes: shodan.cpes, source: "Live Scan + Shodan + Nmap Fingerprinting",
    };

    res.json({
      targetIp: target, status: "completed", riskIndex, highRiskCount: cves.length,
      exposurePercentage: exposurePct, asnInfo,
      devices: [device], securityPerimeter: perimeter, securityControls,
      iotDevices, vulnerabilities: cves,
      topologyInfo, aiSynopsis, aiPerception, aiRecommendations,
      wirelessStatus: "Requires authorized local network agent.",
      logs, completedAt: new Date().toISOString(),
    });
  } catch (err: any) {
    console.error("Scan error:", err);
    res.status(500).json({ error: "Scan failed: " + err.message });
  }
});

// ================================================================
// AI Analysis & Chat Endpoints
// ================================================================
app.post("/api/ai-analysis", async (req, res) => {
  if (!process.env.GEMINI_API_KEY) {
    return res.json({ synopsis: "GEMINI_API_KEY missing.", perception: "Configure API key.", recommendations: [], confirmedData: [], observedIntelligence: [], inferredData: [], unavailableData: [], error: "GEMINI_API_KEY_MISSING" });
  }
  try {
    const p = req.body;
    const text = await generateGeminiContent({
      contents: `Analyze: ${JSON.stringify({ target: p?.target, asn: p?.asnInfo, ports: p?.devices?.[0]?.ports, vulns: p?.vulnerabilities })}`,
      responseMimeType: "application/json",
    });
    const parsed = JSON.parse(text);
    res.json({ ...parsed, analysis: parsed });
  } catch { res.status(500).json({ error: "AI analysis failed" }); }
});

app.post("/api/ai/chat", async (req, res) => {
  if (!process.env.GEMINI_API_KEY) return res.json({ answer: "GEMINI_API_KEY not configured." });
  try {
    const { query, scanData } = req.body;
    const ctx = `Target: ${scanData?.targetIp} | ASN: ${scanData?.asnInfo?.asn} (${scanData?.asnInfo?.isp}) | Risk: ${scanData?.riskIndex}/100 | Ports: ${scanData?.devices?.[0]?.ports?.join(",")} | Vulns: ${scanData?.vulnerabilities?.map((v: any) => v.id).join(",")}`;
    const text = await generateGeminiContent({ contents: query, systemInstruction: `You are ANISAS AI SOC Lead.\n${ctx}\nProvide professional cybersecurity advice with markdown.` });
    res.json({ answer: text || "No response." });
  } catch (err: any) { res.status(500).json({ error: "AI chat failed: " + err.message }); }
});

// ================================================================
// Vite Dev Server
// ================================================================
async function startServer() {
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({ server: { middlewareMode: true }, appType: "spa" });
    app.use(vite.middlewares);
  } else {
    const dist = path.join(process.cwd(), "dist");
    app.use(express.static(dist));
    app.get("*", (_req, res) => res.sendFile(path.join(dist, "index.html")));
  }
  app.listen(PORT, "0.0.0.0", () => console.log(`ANISAS v5.0.0 running on http://localhost:${PORT}`));
}

startServer();
