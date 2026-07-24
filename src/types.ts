export type RiskLevel = 'Low' | 'Medium' | 'High' | 'Critical' | 'Unknown';

export type DeviceClassification = 
  | 'Gateway'
  | 'IoT_Cam'
  | 'Workstation'
  | 'Server'
  | 'Router'
  | 'Storage'
  | 'Public_Host'
  | 'Service_Node'
  | 'Unknown';

export interface CveItem {
  id: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  cvssScore: number;
  description: string;
  affectedPort?: number;
  publishedDate?: string;
  affectedProduct?: string;
  references?: string[];
  source?: string;
}

export interface Device {
  ip: string;
  mac?: string;
  macAddress?: string;
  macSource?: string;
  vendor?: string;
  hostname: string;
  os: string;
  osConfidence: number;
  ports: number[];
  services: string[];
  classification: DeviceClassification;
  riskLevel: RiskLevel;
  vulnerabilities: CveItem[];
  lastSeen?: string;
  source?: string;
  cpes?: string[];
}

export interface AsnIntelligence {
  asn: string;
  asnNumber?: number;
  isp: string;
  org: string;
  country: string;
  countryCode?: string;
  city: string;
  region: string;
  lat?: number;
  lon?: number;
  timezone?: string;
  cidr: string;
  allocatedPrefix: string;
  routing: string;
  abuseContact: string;
  nocContact: string;
  peerNetworks: string[];
  multipleAsn: boolean;
}

export interface SecurityPerimeter {
  wafProduct: string;
  wafActive: boolean;
  idsIpsSignal: string;
  firewallVendor: string;
  dmzStatus: string;
  confidenceScore: number;
  evidence?: string[];
}

export interface SecurityControlsInfo {
  firewallDetected: boolean | null;
  firewallVendor: string | null;
  wafDetected: boolean | null;
  wafVendor: string | null;
  cdnDetected: boolean | null;
  cdnVendor: string | null;
  dmzDetected: boolean | null;
  tlsPorts?: number[];
  confidence: number;
  evidence: string[];
}

export interface AssetInfo {
  ip: string;
  hostname: string | null;
  type: string;
  operatingSystem: string | null;
  osConfidence: number | null;
  ports: number[];
  cpes: string[];
  risk: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | 'UNKNOWN';
  source: string;
  mac?: string;
  vendor?: string;
  services?: string[];
}

export interface TopologyNode {
  id: string;
  label: string;
  type: 'internet' | 'asn' | 'prefix' | 'target' | 'port' | 'service';
  ip?: string;
  details?: string;
}

export interface TopologyInfo {
  title: string;
  subtitle: string;
  nodes: TopologyNode[];
}

export interface IotDeviceInfo {
  ip: string;
  deviceType: string;
  vendor: string | null;
  model: string | null;
  confidence: number;
  ports: number[];
  evidence: string[];
}

export interface VulnerabilityInfo {
  id: string;
  description: string;
  cvssScore: number;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  publishedDate?: string;
  affectedProduct?: string;
  references?: string[];
  source: string;
  affectedPort?: number;
}

export interface AiAnalysisInfo {
  synopsis: string;
  perception: string;
  recommendations: string[];
  confirmedData: string[];
  observedIntelligence: string[];
  inferredData: string[];
  unavailableData: string[];
}

export interface SystemTelemetry {
  cpuLoad: number;
  memUsage: string;
  threads: number;
  progress: number;
  currentModule: string;
  currentTarget: string;
  scanSpeed: string;
  etaSeconds: number;
  activeTasks: number;
}

export interface LiveLog {
  id: string;
  timestamp: string;
  module: 'MODULE_ASN' | 'MODULE_SCAN' | 'MODULE_OS' | 'MODULE_VULN' | 'MODULE_AI' | 'SYSTEM' | 'SECURITY';
  message: string;
  level: 'info' | 'warn' | 'error' | 'success';
}

export interface ScanResult {
  targetIp: string;
  status: 'idle' | 'scanning' | 'completed' | 'failed';
  riskIndex: number;
  highRiskCount: number;
  exposurePercentage: number;
  asnInfo: AsnIntelligence;
  devices: Device[];
  securityPerimeter: SecurityPerimeter;
  securityControls?: SecurityControlsInfo;
  iotDevices?: IotDeviceInfo[];
  vulnerabilities?: VulnerabilityInfo[];
  topologyInfo?: TopologyInfo;
  aiAnalysisInfo?: AiAnalysisInfo;
  aiSynopsis: string;
  aiPerception: string;
  aiRecommendations: string[];
  logs: LiveLog[];
  completedAt?: string;
  wirelessStatus?: string;
  errorMessage?: string;
}

export interface DynamicScanResult {
  target: string;
  timestamp: string;
  asnInfo: AsnIntelligence;
  assets: AssetInfo[];
  topology: TopologyInfo;
  securityControls: SecurityControlsInfo;
  iotDevices: IotDeviceInfo[];
  vulnerabilities: VulnerabilityInfo[];
  aiAnalysis: AiAnalysisInfo;
}
