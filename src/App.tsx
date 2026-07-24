import React, { useState, useEffect } from 'react';
import { Navbar } from './components/Navbar';
import { Sidebar, ActiveTab } from './components/Sidebar';
import { ThreatAnalysisCard } from './components/ThreatAnalysisCard';
import { AsnIntelligenceCard } from './components/AsnIntelligenceCard';
import { DeviceMatrixTable } from './components/DeviceMatrixTable';
import { LiveLogsTerminal } from './components/LiveLogsTerminal';
import { AiPerceptionCard } from './components/AiPerceptionCard';
import { DeviceDetailModal } from './components/DeviceDetailModal';
import { AiChatPanel } from './components/AiChatPanel';
import { ReportsView } from './components/ReportsView';
import { NetworkTopologyMap } from './components/NetworkTopologyMap';
import { ScanResult, Device, SystemTelemetry } from './types';

const EMPTY: ScanResult = {
  targetIp: '', status: 'idle', riskIndex: 0, highRiskCount: 0, exposurePercentage: 0,
  asnInfo: { asn: '', isp: '', org: '', country: '', city: '', region: '', cidr: '', allocatedPrefix: '', routing: '', abuseContact: '', nocContact: '', peerNetworks: [], multipleAsn: false },
  devices: [],
  securityPerimeter: { wafProduct: '', wafActive: false, idsIpsSignal: '', firewallVendor: '', dmzStatus: '', confidenceScore: 0 },
  securityControls: { firewallDetected: null, firewallVendor: null, wafDetected: null, wafVendor: null, cdnDetected: null, cdnVendor: null, dmzDetected: null, confidence: 0, evidence: [] },
  iotDevices: [], vulnerabilities: [], topologyInfo: undefined,
  aiSynopsis: '', aiPerception: '', aiRecommendations: [], logs: [],
};

export default function App() {
  const [tab, setTab] = useState<ActiveTab>('dashboard');
  const [ip, setIp] = useState('');
  const [scanning, setScanning] = useState(false);
  const [done, setDone] = useState(false);
  const [selDevice, setSelDevice] = useState<Device | null>(null);
  const [data, setData] = useState<ScanResult>(EMPTY);

  const [telemetry, setTelemetry] = useState<SystemTelemetry>({
    cpuLoad: 8, memUsage: '2.1 GB', threads: 64, progress: 0,
    currentModule: 'IDLE', currentTarget: '', scanSpeed: '0 pps', etaSeconds: 0, activeTasks: 0,
  });

  useEffect(() => {
    const t = setInterval(() => setTelemetry((p) => ({ ...p, cpuLoad: scanning ? 40 + Math.random() * 35 : 6 + Math.random() * 5, threads: scanning ? 200 + Math.floor(Math.random() * 80) : 48 + Math.floor(Math.random() * 16) })), 2500);
    return () => clearInterval(t);
  }, [scanning]);

  const scan = async (target: string) => {
    setIp(target);
    setScanning(true);
    setDone(false);
    setData(EMPTY);
    setTelemetry((p) => ({ ...p, currentTarget: target, currentModule: 'SCANNING', progress: 5, activeTasks: 1, memUsage: '4.8 GB' }));

    try {
      const r = await fetch('/api/scan/start', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ip: target }) });
      if (!r.ok) { const e = await r.json(); alert('Scan error: ' + (e.error || 'Failed')); return; }
      const result: ScanResult = await r.json();
      setData(result);
      setDone(true);
      setTelemetry((p) => ({ ...p, currentModule: 'COMPLETE', progress: 100, activeTasks: 0, memUsage: '3.2 GB' }));
    } catch (e) { alert('Backend connection failed. Is the server running?'); }
    finally { setScanning(false); }
  };

  const P = ({ title }: { title: string }) => (
    <div className="col-span-12 row-span-6 bg-[#0a0f1e] border border-white/10 rounded-2xl p-6 flex flex-col items-center justify-center">
      <div className="w-16 h-16 rounded-full bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center mb-4">
        <svg className="w-8 h-8 text-cyan-400/50" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M21 21l-5.197-5.197m0 0A7.5 7.5 0 105.196 5.196a7.5 7.5 0 0010.607 10.607z" /></svg>
      </div>
      <h3 className="text-sm font-bold text-slate-400 font-mono mb-1">{title}</h3>
      <p className="text-xs text-slate-600 font-mono">Enter a public IP above and start a scan.</p>
    </div>
  );

  return (
    <div className="flex flex-col h-screen w-screen bg-[#020617] text-slate-300 font-sans overflow-hidden select-none">
      <Navbar onStartScan={scan} isScanning={scanning} telemetry={telemetry} currentIp={ip} />

      <div className="flex flex-1 overflow-hidden">
        <Sidebar activeTab={tab} onTabChange={setTab} />

        <main className="flex-1 p-6 grid grid-cols-12 grid-rows-6 gap-6 overflow-hidden relative">
          <div className="absolute top-1/4 left-1/4 w-96 h-96 bg-cyan-900/10 blur-[120px] rounded-full pointer-events-none" />

          {/* ============ DASHBOARD ============ */}
          {tab === 'dashboard' && (
            done ? (
              <>
                <ThreatAnalysisCard scanResult={data} />
                <AsnIntelligenceCard asnInfo={data.asnInfo} aiSynopsis={data.aiSynopsis} />
                <DeviceMatrixTable devices={data.devices} onSelectDevice={setSelDevice} />
                <LiveLogsTerminal logs={data.logs} />
                <AiPerceptionCard perimeter={data.securityPerimeter} perceptionText={data.aiPerception} />
              </>
            ) : <P title="AWAITING SCAN INITIALIZATION" />
          )}

          {/* ============ ASN ============ */}
          {tab === 'asn' && (
            done ? (
              <div className="col-span-12 row-span-6 bg-[#0a0f1e] border border-white/10 rounded-2xl p-6 font-mono overflow-y-auto space-y-4">
                <div className="flex items-center justify-between border-b border-white/10 pb-3">
                  <h2 className="text-base font-bold text-white">ASN & BGP Intelligence — {data.targetIp}</h2>
                  <span className="px-3 py-1 bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 text-xs rounded-lg">LIVE</span>
                </div>
                <div className="grid grid-cols-3 gap-3">
                  {[
                    ['ASN', data.asnInfo.asn, 'text-cyan-400'],
                    ['Organization', data.asnInfo.org, 'text-white'],
                    ['ISP', data.asnInfo.isp, 'text-cyan-300'],
                    ['Country', `${data.asnInfo.country} (${data.asnInfo.countryCode || ''})`, 'text-white'],
                    ['Region', data.asnInfo.region, 'text-white'],
                    ['City', data.asnInfo.city, 'text-white'],
                    ['BGP Prefix', data.asnInfo.cidr, 'text-emerald-400'],
                    ['Allocated Prefix', data.asnInfo.allocatedPrefix, 'text-emerald-300'],
                    ['Routing', data.asnInfo.routing, 'text-cyan-300'],
                    ['Timezone', data.asnInfo.timezone || 'N/A', 'text-white'],
                    ['Lat / Lon', data.asnInfo.lat && data.asnInfo.lon ? `${data.asnInfo.lat.toFixed(4)}, ${data.asnInfo.lon.toFixed(4)}` : 'N/A', 'text-white'],
                    ['Abuse Contact', data.asnInfo.abuseContact, 'text-cyan-300'],
                    ['NOC Contact', data.asnInfo.nocContact, 'text-cyan-300'],
                  ].map(([label, val, color]) => (
                    <div key={label as string} className="p-3 bg-white/5 rounded-xl border border-white/10 space-y-1">
                      <span className="text-slate-500 text-[10px] block uppercase">{label}</span>
                      <span className={`text-sm font-bold ${color}`}>{val || 'N/A'}</span>
                    </div>
                  ))}
                </div>
                {data.asnInfo.peerNetworks && data.asnInfo.peerNetworks.length > 0 && (
                  <div className="p-4 bg-white/5 rounded-xl border border-white/10 space-y-2">
                    <span className="text-slate-500 text-xs block uppercase">Upstream / Peer Networks (BGPView)</span>
                    <div className="flex flex-wrap gap-2">
                      {data.asnInfo.peerNetworks.map((p, i) => (
                        <span key={i} className="px-3 py-1 bg-cyan-500/10 border border-cyan-500/20 text-cyan-300 text-xs rounded-lg font-mono">{p}</span>
                      ))}
                    </div>
                  </div>
                )}
                <div className="p-4 bg-cyan-950/20 border border-cyan-500/20 rounded-xl space-y-2">
                  <span className="text-cyan-400 text-xs font-bold block uppercase">AI Synopsis</span>
                  <p className="text-xs text-slate-300 leading-relaxed italic">"{data.aiSynopsis}"</p>
                </div>
              </div>
            ) : <P title="ASN INTELLIGENCE" />
          )}

          {/* ============ DEVICES ============ */}
          {tab === 'devices' && (
            done ? (
              <div className="col-span-12 row-span-6">
                <DeviceMatrixTable devices={data.devices} onSelectDevice={setSelDevice} />
              </div>
            ) : <P title="DEVICE MATRIX" />
          )}

          {/* ============ TOPOLOGY ============ */}
          {tab === 'topology' && (
            done ? <NetworkTopologyMap scanResult={data} /> : <P title="NETWORK TOPOLOGY" />
          )}

          {/* ============ PERIMETER ============ */}
          {tab === 'perimeter' && (
            done ? (
              <div className="col-span-12 row-span-6 bg-[#0a0f1e] border border-white/10 rounded-2xl p-6 space-y-4 overflow-y-auto font-mono">
                <div className="flex items-center justify-between border-b border-white/10 pb-3">
                  <h2 className="text-base font-bold text-white">Security Perimeter — {data.targetIp}</h2>
                  <span className="px-3 py-1 bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 text-xs rounded-lg">
                    CONFIDENCE: {data.securityControls?.confidence || data.securityPerimeter.confidenceScore}%
                  </span>
                </div>

                {/* Row 1: Firewall / WAF / CDN */}
                <div className="grid grid-cols-3 gap-3">
                  <div className="p-4 bg-white/5 rounded-xl border border-white/10">
                    <span className="text-slate-500 text-[10px] block uppercase mb-1">Firewall</span>
                    {data.securityControls?.firewallDetected ? (
                      <div className="space-y-1">
                        <span className="text-sm font-bold text-emerald-400 block">{data.securityControls.firewallVendor}</span>
                        <span className="text-[10px] text-emerald-400 font-bold bg-emerald-500/10 px-2 py-0.5 rounded inline-block">DETECTED</span>
                      </div>
                    ) : (
                      <div className="space-y-1">
                        <span className="text-sm font-bold text-slate-400 block">Insufficient External Evidence</span>
                        <span className="text-[10px] text-slate-500 bg-white/5 px-2 py-0.5 rounded inline-block">Requires banner or management port response</span>
                      </div>
                    )}
                  </div>
                  <div className="p-4 bg-white/5 rounded-xl border border-white/10">
                    <span className="text-slate-500 text-[10px] block uppercase mb-1">WAF / Reverse Proxy</span>
                    {data.securityControls?.wafDetected ? (
                      <div className="space-y-1">
                        <span className="text-sm font-bold text-emerald-400 block">{data.securityControls.wafVendor}</span>
                        <span className="text-[10px] text-emerald-400 font-bold bg-emerald-500/10 px-2 py-0.5 rounded inline-block">WAF ACTIVE</span>
                      </div>
                    ) : (
                      <div className="space-y-1">
                        <span className="text-sm font-bold text-slate-400 block">No WAF Signature Found</span>
                        <span className="text-[10px] text-slate-500 bg-white/5 px-2 py-0.5 rounded inline-block">No Cloudflare/Akamai/AWS/Imperva headers detected</span>
                      </div>
                    )}
                  </div>
                  <div className="p-4 bg-white/5 rounded-xl border border-white/10">
                    <span className="text-slate-500 text-[10px] block uppercase mb-1">CDN / Edge</span>
                    {data.securityControls?.cdnDetected ? (
                      <div className="space-y-1">
                        <span className="text-sm font-bold text-emerald-400 block">{data.securityControls.cdnVendor}</span>
                        <span className="text-[10px] text-emerald-400 font-bold bg-emerald-500/10 px-2 py-0.5 rounded inline-block">CDN DETECTED</span>
                      </div>
                    ) : (
                      <div className="space-y-1">
                        <span className="text-sm font-bold text-slate-400 block">Direct Origin Server</span>
                        <span className="text-[10px] text-slate-500 bg-white/5 px-2 py-0.5 rounded inline-block">No CDN edge network identified</span>
                      </div>
                    )}
                  </div>
                </div>

                {/* Row 2: IDS/IPS / DMZ / TLS */}
                <div className="grid grid-cols-3 gap-3">
                  <div className="p-4 bg-white/5 rounded-xl border border-white/10">
                    <span className="text-slate-500 text-[10px] block uppercase mb-1">IDS/IPS Signal</span>
                    <span className="text-sm font-bold text-slate-400 block">Cannot determine externally</span>
                    <span className="text-[10px] text-slate-500 bg-white/5 px-2 py-0.5 rounded inline-block">Requires internal network agent</span>
                  </div>
                  <div className="p-4 bg-white/5 rounded-xl border border-white/10">
                    <span className="text-slate-500 text-[10px] block uppercase mb-1">DMZ Segmentation</span>
                    <span className="text-sm font-bold text-slate-400 block">Cannot determine externally</span>
                    <span className="text-[10px] text-slate-500 bg-white/5 px-2 py-0.5 rounded inline-block">Requires internal network topology</span>
                  </div>
                  <div className="p-4 bg-white/5 rounded-xl border border-white/10">
                    <span className="text-slate-500 text-[10px] block uppercase mb-1">TLS Endpoints</span>
                    {data.securityControls?.tlsPorts && data.securityControls.tlsPorts.length > 0 ? (
                      <div className="space-y-1">
                        <span className="text-sm font-bold text-emerald-400 block">{data.securityControls.tlsPorts.join(', ')}</span>
                        <span className="text-[10px] text-emerald-400 font-bold bg-emerald-500/10 px-2 py-0.5 rounded inline-block">{data.securityControls.tlsPorts.length} TLS PORT(S)</span>
                      </div>
                    ) : (
                      <div className="space-y-1">
                        <span className="text-sm font-bold text-slate-400 block">No TLS Ports Detected</span>
                        <span className="text-[10px] text-slate-500 bg-white/5 px-2 py-0.5 rounded inline-block">HTTPS may be on non-standard ports</span>
                      </div>
                    )}
                  </div>
                </div>

                {/* Scan Summary */}
                <div className="grid grid-cols-4 gap-3">
                  <div className="p-3 bg-white/5 rounded-xl border border-white/10 text-center">
                    <span className="text-2xl font-bold text-cyan-400 block">{data.devices?.[0]?.ports?.length || 0}</span>
                    <span className="text-[10px] text-slate-500 uppercase">Open Ports</span>
                  </div>
                  <div className="p-3 bg-white/5 rounded-xl border border-white/10 text-center">
                    <span className="text-2xl font-bold text-red-400 block">{data.vulnerabilities?.length || 0}</span>
                    <span className="text-[10px] text-slate-500 uppercase">CVEs Found</span>
                  </div>
                  <div className="p-3 bg-white/5 rounded-xl border border-white/10 text-center">
                    <span className="text-2xl font-bold text-emerald-400 block">{data.securityControls?.tlsPorts?.length || 0}</span>
                    <span className="text-[10px] text-slate-500 uppercase">TLS Ports</span>
                  </div>
                  <div className="p-3 bg-white/5 rounded-xl border border-white/10 text-center">
                    <span className="text-2xl font-bold text-white block">{data.riskIndex}</span>
                    <span className="text-[10px] text-slate-500 uppercase">Risk Index</span>
                  </div>
                </div>

                {/* Evidence Trail */}
                <div className="p-4 bg-white/5 rounded-xl border border-white/10 space-y-2">
                  <h3 className="text-xs font-bold text-cyan-400 uppercase">Evidence Trail</h3>
                  <ul className="space-y-1">
                    {(data.securityControls?.evidence || data.securityPerimeter.evidence || []).map((ev, i) => (
                      <li key={i} className="text-xs text-slate-300 flex items-start space-x-2">
                        <span className="text-cyan-400">{'>'}</span><span>{ev}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            ) : <P title="SECURITY PERIMETER" />
          )}

          {/* ============ IoT ============ */}
          {tab === 'iot' && (
            done ? (
              <div className="col-span-12 row-span-6 bg-[#0a0f1e] border border-white/10 rounded-2xl p-6 font-mono overflow-y-auto space-y-4">
                <h2 className="text-base font-bold text-white border-b border-white/10 pb-3">IoT & Surveillance Discovery</h2>
                {data.iotDevices && data.iotDevices.length > 0 ? (
                  data.iotDevices.map((dev, idx) => (
                    <div key={idx} className="p-5 bg-red-500/10 border border-red-500/30 rounded-xl space-y-3">
                      <div className="flex items-center justify-between">
                        <h3 className="text-sm font-bold text-red-400">{dev.deviceType} ({dev.ip})</h3>
                        <span className="text-xs font-bold px-2 py-0.5 bg-red-500/20 text-red-300 rounded">CONFIDENCE: {dev.confidence}%</span>
                      </div>
                      <div className="grid grid-cols-2 gap-3 text-xs text-slate-300">
                        <div><span className="text-slate-500 block">Vendor:</span><span className="text-white font-semibold">{dev.vendor || 'Generic'}</span></div>
                        <div><span className="text-slate-500 block">Open Ports:</span><span className="text-cyan-300 font-semibold">{dev.ports.join(', ') || 'None'}</span></div>
                      </div>
                      {dev.evidence.length > 0 && (
                        <div className="space-y-1">
                          {dev.evidence.map((ev, i) => <div key={i} className="text-xs text-slate-300 flex items-start space-x-1"><span className="text-red-400">*</span><span>{ev}</span></div>)}
                        </div>
                      )}
                    </div>
                  ))
                ) : (
                  <div className="p-5 bg-white/5 border border-white/10 rounded-xl space-y-2">
                    <h3 className="text-sm font-bold text-slate-300">No IoT/CCTV Signatures Detected</h3>
                    <p className="text-xs text-slate-400">No RTSP (554), DVR (37777), or camera CPE banners found for {data.targetIp}.</p>
                  </div>
                )}
                {data.vulnerabilities && data.vulnerabilities.length > 0 && (
                  <div className="space-y-2">
                    <h3 className="text-sm font-bold text-slate-300">Correlated CVEs ({data.vulnerabilities.length})</h3>
                    {data.vulnerabilities.map((v) => (
                      <div key={v.id} className="p-3 bg-red-500/10 border border-red-500/20 rounded-xl flex justify-between items-center">
                        <span className="text-red-400 font-bold text-xs">{v.id}</span>
                        <span className="text-[10px] text-slate-300">{v.severity} | CVSS {v.cvssScore}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ) : <P title="IoT DISCOVERY" />
          )}

          {/* ============ CHAT ============ */}
          {tab === 'chat' && <AiChatPanel scanResult={data} />}

          {/* ============ REPORTS ============ */}
          {tab === 'reports' && <ReportsView scanResult={data} />}
        </main>
      </div>

      <footer className="h-8 bg-[#0a0f1e] border-t border-white/10 px-6 flex items-center justify-between text-[10px] text-slate-500 font-mono">
        <div className="flex space-x-6">
          <span>NODE: <span className="text-cyan-500 font-semibold">US-EAST-01</span></span>
          <span>LATENCY: <span className="text-cyan-500 font-semibold">24ms</span></span>
          <span>DB_SYNC: <span className="text-emerald-500 font-semibold">OK</span></span>
        </div>
        <div className="flex items-center space-x-4">
          <span>v5.0.0-DYNAMIC</span>
          <span className="text-slate-200 bg-slate-800 px-2 py-0.5 rounded font-bold border border-white/10">ANISAS ENCRYPTED</span>
        </div>
      </footer>

      <DeviceDetailModal device={selDevice} onClose={() => setSelDevice(null)} />
    </div>
  );
}
