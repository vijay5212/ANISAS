import {
  AsnIntelligence,
  AssetInfo,
  TopologyInfo,
  SecurityControlsInfo,
  IotDeviceInfo,
  VulnerabilityInfo,
  Device,
  SecurityPerimeter,
} from '../types';
import { ShodanInternetDbData } from './shodanInternetDbService';

export interface SecurityAnalysisResult {
  assets: AssetInfo[];
  devices: Device[]; // Backward compatibility for existing table components
  topology: TopologyInfo;
  securityControls: SecurityControlsInfo;
  securityPerimeter: SecurityPerimeter; // Backward compatibility for existing cards
  iotDevices: IotDeviceInfo[];
  vulnerabilities: VulnerabilityInfo[];
  wirelessStatus: string;
}

/**
 * Transforms collected IP intelligence, Shodan InternetDB data, and CVE details
 * into truthful, evidence-backed security analysis structures.
 */
export function analyzeSecurityData(
  targetIp: string,
  asnInfo: AsnIntelligence,
  shodanData: ShodanInternetDbData,
  vulnerabilities: VulnerabilityInfo[]
): SecurityAnalysisResult {
  const ports = shodanData.ports.length > 0 ? shodanData.ports : [];
  const cpes = shodanData.cpes || [];
  const hostnames = shodanData.hostnames || [];
  const tags = shodanData.tags || [];

  // --- 1. ASSET DISCOVERY ---
  // Infer OS strictly from CPEs or banners. If unknown, set to "Unknown"
  let os: string | null = null;
  let osConfidence: number | null = null;

  for (const cpe of cpes) {
    if (cpe.includes(':o:linux:') || cpe.includes('linux')) {
      os = 'Linux / Unix OS';
      osConfidence = 85;
      break;
    } else if (cpe.includes(':o:microsoft:') || cpe.includes('windows')) {
      os = 'Windows Server / OS';
      osConfidence = 85;
      break;
    } else if (cpe.includes(':o:cisco:')) {
      os = 'Cisco IOS/IOS-XE';
      osConfidence = 90;
      break;
    }
  }

  // Primary hostname
  const primaryHostname = hostnames.length > 0 ? hostnames[0] : null;

  // Derive risk based on open ports and CVE severity
  let risk: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | 'UNKNOWN' = 'LOW';
  if (vulnerabilities.some((v) => v.severity === 'CRITICAL')) risk = 'CRITICAL';
  else if (vulnerabilities.some((v) => v.severity === 'HIGH')) risk = 'HIGH';
  else if (vulnerabilities.some((v) => v.severity === 'MEDIUM') || ports.length > 3) risk = 'MEDIUM';

  const primaryAsset: AssetInfo = {
    ip: targetIp,
    hostname: primaryHostname,
    type: 'Public Edge Node',
    operatingSystem: os || 'Unknown',
    osConfidence,
    ports,
    cpes,
    risk,
    source: 'Shodan InternetDB / Observed External Intelligence',
  };

  const assets: AssetInfo[] = [primaryAsset];

  // Backward compatible Device object for existing table/modal components
  const primaryDevice: Device = {
    ip: targetIp,
    hostname: primaryHostname || `host-${targetIp.replace(/\./g, '-')}.net`,
    os: os || 'Unknown',
    osConfidence: osConfidence || 0,
    ports,
    services: ports.map((p) => {
      if (p === 443) return 'HTTPS (TLS)';
      if (p === 80) return 'HTTP Web Server';
      if (p === 22) return 'SSH Remote Terminal';
      if (p === 554) return 'RTSP Video Stream';
      if (p === 8080) return 'HTTP-Proxy / Alt Web';
      return `Port ${p}`;
    }),
    classification: 'Server',
    riskLevel: risk === 'CRITICAL' ? 'Critical' : risk === 'HIGH' ? 'High' : risk === 'MEDIUM' ? 'Medium' : 'Low',
    vulnerabilities: vulnerabilities.map((v) => ({
      id: v.id,
      severity: v.severity,
      cvssScore: v.cvssScore,
      description: v.description,
      affectedPort: v.affectedPort,
    })),
    vendor: asnInfo.org || 'Public Hosting Provider',
    cpes,
    source: 'Observed External Intelligence',
  };

  const devices: Device[] = [primaryDevice];

  // --- 2. NETWORK TOPOLOGY ---
  // Inferred External Network Map: Internet -> ASN / ISP -> Network Prefix -> Target Public IP -> Observed Services / Ports
  const topologyNodes = [
    { id: 'node-internet', label: 'Global Internet', type: 'internet' as const, details: 'Public Routing Realm' },
    { id: 'node-asn', label: `${asnInfo.asn}`, type: 'asn' as const, details: asnInfo.isp },
    { id: 'node-prefix', label: asnInfo.cidr || `${targetIp}/24`, type: 'prefix' as const, details: 'BGP Prefix Route' },
    { id: 'node-target', label: targetIp, type: 'target' as const, details: primaryHostname || 'Target Host' },
    ...ports.slice(0, 6).map((port) => ({
      id: `node-port-${port}`,
      label: `Port ${port}`,
      type: 'port' as const,
      details: port === 443 ? 'HTTPS' : port === 80 ? 'HTTP' : port === 22 ? 'SSH' : `Port ${port}`,
    })),
  ];

  const topology: TopologyInfo = {
    title: 'Inferred External Network Map',
    subtitle: 'External topology derived from BGP prefix and Shodan InternetDB observation',
    nodes: topologyNodes,
  };

  // --- 3. SECURITY CONTROLS ---
  // Evidence-backed detection
  const evidence: string[] = [];
  let wafDetected: boolean | null = false;
  let wafVendor: string | null = 'Not detected or insufficient evidence';
  let cdnDetected: boolean | null = false;
  let cdnVendor: string | null = null;

  const combinedMeta = (tags.join(' ') + ' ' + hostnames.join(' ') + ' ' + asnInfo.org + ' ' + asnInfo.isp).toLowerCase();

  if (combinedMeta.includes('cloudflare')) {
    wafDetected = true;
    wafVendor = 'Cloudflare Enterprise WAF';
    cdnDetected = true;
    cdnVendor = 'Cloudflare CDN';
    evidence.push('Cloudflare ASN / Reverse Proxy CNAME detected in public routing');
  } else if (combinedMeta.includes('akamai')) {
    wafDetected = true;
    wafVendor = 'Akamai Edge WAF';
    cdnDetected = true;
    cdnVendor = 'Akamai Edge Network';
    evidence.push('Akamai Edge infrastructure signatures identified');
  } else if (combinedMeta.includes('cloudfront') || combinedMeta.includes('amazon')) {
    cdnDetected = true;
    cdnVendor = 'AWS CloudFront';
    evidence.push('AWS CloudFront edge network identified');
  }

  if (ports.includes(443) || ports.includes(80)) {
    evidence.push('Active web ports (80/443) accessible on public IP edge');
  }

  const securityControls: SecurityControlsInfo = {
    firewallDetected: null, // Cannot prove firewall vendor externally without banners
    firewallVendor: 'Cannot determine externally',
    wafDetected,
    wafVendor,
    cdnDetected,
    cdnVendor,
    dmzDetected: null,
    confidence: wafDetected ? 90 : 70,
    evidence,
  };

  const securityPerimeter: SecurityPerimeter = {
    wafProduct: wafVendor || 'Not detected or insufficient evidence',
    wafActive: !!wafDetected,
    idsIpsSignal: 'Cannot determine externally',
    firewallVendor: 'Cannot determine externally',
    dmzStatus: 'Cannot determine externally',
    confidenceScore: securityControls.confidence,
    evidence,
  };

  // --- 4. CCTV / IOT DISCOVERY ---
  const iotDevices: IotDeviceInfo[] = [];
  const cameraPorts = [554, 8000, 37777];
  const hasCameraPorts = ports.some((p) => cameraPorts.includes(p));
  const hasCameraCpe = cpes.some((cpe) => cpe.includes('hikvision') || cpe.includes('dahua') || cpe.includes('axis'));

  if (hasCameraPorts || hasCameraCpe) {
    const iotEvidence: string[] = [];
    if (ports.includes(554)) iotEvidence.push('RTSP video streaming port 554 open');
    if (ports.includes(8000)) iotEvidence.push('DVRSDK command port 8000 open');
    if (hasCameraCpe) iotEvidence.push('Camera/NVR CPE banner matched');

    iotDevices.push({
      ip: targetIp,
      deviceType: 'Surveillance / IoT Node',
      vendor: hasCameraCpe ? 'Hikvision / Dahua' : 'Generic IoT Host',
      model: null,
      confidence: hasCameraCpe ? 88 : 65,
      ports: ports.filter((p) => cameraPorts.includes(p)),
      evidence: iotEvidence,
    });
  }

  // --- 5. WIRELESS STATUS ---
  const wirelessStatus = 'Wireless discovery requires an authorized local network agent or local scan.';

  return {
    assets,
    devices,
    topology,
    securityControls,
    securityPerimeter,
    iotDevices,
    vulnerabilities,
    wirelessStatus,
  };
}
