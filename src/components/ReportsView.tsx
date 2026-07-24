import React from 'react';
import { Download, FileJson, FileText, CheckCircle2 } from 'lucide-react';
import { ScanResult } from '../types';

interface ReportsViewProps {
  scanResult: ScanResult;
}

export const ReportsView: React.FC<ReportsViewProps> = ({ scanResult }) => {
  const downloadJson = () => {
    const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(scanResult, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute("href", dataStr);
    downloadAnchor.setAttribute("download", `ANISAS-Intelligence-${scanResult.targetIp}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  };

  const printPdf = () => {
    window.print();
  };

  return (
    <div className="col-span-12 row-span-6 bg-[#0a0f1e] border border-white/10 rounded-2xl p-6 overflow-y-auto space-y-6">
      <div className="flex justify-between items-center border-b border-white/10 pb-4">
        <div>
          <h2 className="text-lg font-bold text-white tracking-wide font-mono">ANISAS Intelligence Reports</h2>
          <p className="text-xs text-slate-400 font-mono">Target Node: {scanResult.targetIp} • Generated: {new Date().toLocaleString()}</p>
        </div>
        <div className="flex space-x-3">
          <button
            onClick={downloadJson}
            className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-cyan-400 font-mono text-xs rounded-xl border border-cyan-500/30 flex items-center space-x-2 transition-all cursor-pointer"
          >
            <FileJson className="w-4 h-4" />
            <span>EXPORT MACHINE JSON</span>
          </button>
          <button
            onClick={printPdf}
            className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-mono font-bold text-xs rounded-xl flex items-center space-x-2 transition-all shadow-[0_0_15px_rgba(6,182,212,0.3)] cursor-pointer"
          >
            <Download className="w-4 h-4" />
            <span>EXPORT EXECUTIVE PDF</span>
          </button>
        </div>
      </div>

      <div className="grid grid-cols-3 gap-6">
        <div className="p-5 bg-white/5 rounded-2xl border border-white/10 space-y-3">
          <div className="flex items-center space-x-2 text-cyan-400">
            <CheckCircle2 className="w-5 h-5" />
            <h3 className="font-bold text-sm font-mono text-white">ASN & BGP Summary</h3>
          </div>
          <p className="text-xs text-slate-300 leading-relaxed font-mono">
            Full BGP routing path, ASN {scanResult.asnInfo.asn}, ISP {scanResult.asnInfo.isp}, and verified NetRange {scanResult.asnInfo.cidr}.
          </p>
        </div>

        <div className="p-5 bg-white/5 rounded-2xl border border-white/10 space-y-3">
          <div className="flex items-center space-x-2 text-cyan-400">
            <CheckCircle2 className="w-5 h-5" />
            <h3 className="font-bold text-sm font-mono text-white">Perimeter Hardening</h3>
          </div>
          <p className="text-xs text-slate-300 leading-relaxed font-mono">
            Firewall {scanResult.securityPerimeter.firewallVendor}, WAF {scanResult.securityPerimeter.wafProduct}, DMZ isolation metrics.
          </p>
        </div>

        <div className="p-5 bg-white/5 rounded-2xl border border-white/10 space-y-3">
          <div className="flex items-center space-x-2 text-cyan-400">
            <CheckCircle2 className="w-5 h-5" />
            <h3 className="font-bold text-sm font-mono text-white">CVE Correlation</h3>
          </div>
          <p className="text-xs text-slate-300 leading-relaxed font-mono">
            Correlated {scanResult.highRiskCount} high/critical vulnerabilities across discovered subnet endpoints.
          </p>
        </div>
      </div>

      {/* AI Executive Recommendations */}
      <div className="p-6 bg-cyan-950/20 border border-cyan-500/20 rounded-2xl space-y-4">
        <h3 className="text-xs font-bold text-cyan-400 uppercase tracking-widest font-mono">
          AI Perception Recommendations Summary
        </h3>
        <ul className="space-y-2">
          {scanResult.aiRecommendations.map((rec, i) => (
            <li key={i} className="text-xs text-slate-200 font-mono flex items-start space-x-2">
              <span className="text-cyan-400 font-bold">•</span>
              <span>{rec}</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
};
