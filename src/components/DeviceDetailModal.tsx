import React from 'react';
import { X, Server, ShieldAlert, Cpu, AlertTriangle, Key } from 'lucide-react';
import { Device } from '../types';

interface DeviceDetailModalProps {
  device: Device | null;
  onClose: () => void;
}

export const DeviceDetailModal: React.FC<DeviceDetailModalProps> = ({ device, onClose }) => {
  if (!device) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4 animate-in fade-in duration-200">
      <div className="bg-[#0a0f1e] border border-cyan-500/30 rounded-2xl w-full max-w-2xl overflow-hidden shadow-[0_0_50px_rgba(6,182,212,0.15)] flex flex-col max-h-[90vh]">
        {/* Header */}
        <div className="px-6 py-4 bg-white/5 border-b border-white/10 flex justify-between items-center">
          <div className="flex items-center space-x-3">
            <div className="p-2 bg-cyan-500/10 border border-cyan-500/30 rounded-lg text-cyan-400">
              <Server className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-base font-bold text-white font-mono">{device.ip}</h2>
              <p className="text-xs text-slate-400 font-mono">{device.hostname}</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 text-slate-400 hover:text-white hover:bg-white/10 rounded-lg transition-colors cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Content */}
        <div className="p-6 overflow-y-auto space-y-6 font-mono text-xs">
          {/* Metadata Grid */}
          <div className="grid grid-cols-2 gap-4">
            <div className="p-3 bg-white/5 rounded-xl border border-white/5 space-y-1">
              <span className="text-[10px] text-slate-500 uppercase block">MAC Address</span>
              {device.macAddress ? (
                <div>
                  <span className="text-emerald-400 font-semibold">{device.macAddress}</span>
                  {device.vendor && <span className="text-[10px] text-slate-400 ml-2">({device.vendor})</span>}
                  {device.macSource && <div className="text-[9px] text-slate-500 mt-0.5">{device.macSource}</div>}
                </div>
              ) : (
                <span className="text-slate-500 italic">Not available (remote scan - MAC is Layer 2 only)</span>
              )}
            </div>
            <div className="p-3 bg-white/5 rounded-xl border border-white/5 space-y-1">
              <span className="text-[10px] text-slate-500 uppercase block">Hardware Vendor</span>
              <span className="text-white font-semibold">{device.vendor}</span>
            </div>
            <div className="p-3 bg-white/5 rounded-xl border border-white/5 space-y-1">
              <span className="text-[10px] text-slate-500 uppercase block">Operating System</span>
              <span className="text-cyan-400 font-semibold">{device.os} ({device.osConfidence}% match)</span>
            </div>
            <div className="p-3 bg-white/5 rounded-xl border border-white/5 space-y-1">
              <span className="text-[10px] text-slate-500 uppercase block">Classification</span>
              <span className="text-white font-semibold">{device.classification}</span>
            </div>
          </div>

          {/* Open Ports & Services */}
          <div>
            <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-2 flex items-center space-x-1.5">
              <Cpu className="w-4 h-4 text-cyan-400" />
              <span>Discovered Ports & Services</span>
            </h3>
            <div className="bg-black/40 rounded-xl border border-white/10 p-3 divide-y divide-white/5">
              {device.ports.map((port, idx) => (
                <div key={port} className="py-2 first:pt-0 last:pb-0 flex justify-between items-center">
                  <div className="flex items-center space-x-2">
                    <span className="px-2 py-0.5 bg-cyan-500/20 text-cyan-300 font-bold rounded">
                      Port {port}
                    </span>
                    <span className="text-slate-300">{device.services[idx] || 'Active Service'}</span>
                  </div>
                  <span className="text-slate-500 text-[10px]">TCP LISTEN</span>
                </div>
              ))}
            </div>
          </div>

          {/* CVE Vulnerabilities */}
          <div>
            <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-2 flex items-center space-x-1.5">
              <ShieldAlert className="w-4 h-4 text-red-400" />
              <span>Associated CVE Vulnerabilities</span>
            </h3>
            {device.vulnerabilities.length === 0 ? (
              <div className="p-3 bg-emerald-500/10 border border-emerald-500/20 rounded-xl text-emerald-400">
                No high or critical CVE vulnerabilities correlated for this node profile.
              </div>
            ) : (
              <div className="space-y-2">
                {device.vulnerabilities.map((vuln) => (
                  <div key={vuln.id} className="p-3 bg-red-500/10 border border-red-500/20 rounded-xl space-y-1">
                    <div className="flex justify-between items-center">
                      <span className="text-red-400 font-bold">{vuln.id}</span>
                      <span className="px-2 py-0.5 bg-red-500 text-slate-900 font-bold text-[10px] rounded">
                        CVSS {vuln.cvssScore} ({vuln.severity})
                      </span>
                    </div>
                    <p className="text-slate-300 text-[11px] leading-relaxed">{vuln.description}</p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Footer */}
        <div className="px-6 py-3 bg-white/5 border-t border-white/10 flex justify-end">
          <button
            onClick={onClose}
            className="px-4 py-1.5 bg-slate-800 hover:bg-slate-700 text-white rounded-lg text-xs font-mono font-semibold transition-colors cursor-pointer"
          >
            Close Details
          </button>
        </div>
      </div>
    </div>
  );
};
