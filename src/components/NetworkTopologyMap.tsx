import React from 'react';
import { Share2, Globe, Server, ShieldAlert, Laptop, Camera, Wifi } from 'lucide-react';
import { ScanResult } from '../types';

interface NetworkTopologyMapProps {
  scanResult: ScanResult;
}

export const NetworkTopologyMap: React.FC<NetworkTopologyMapProps> = ({ scanResult }) => {
  const getIcon = (type: string) => {
    switch (type) {
      case 'Gateway': return <ShieldAlert className="w-5 h-5 text-cyan-400" />;
      case 'IoT_Cam': return <Camera className="w-5 h-5 text-red-400" />;
      case 'Workstation': return <Laptop className="w-5 h-5 text-yellow-400" />;
      case 'Server': return <Server className="w-5 h-5 text-emerald-400" />;
      default: return <Server className="w-5 h-5 text-emerald-400" />;
    }
  };

  const getRiskColor = (risk: string) => {
    switch (risk) {
      case 'Critical': return 'border-red-500/50 shadow-[0_0_12px_rgba(239,68,68,0.3)]';
      case 'High': return 'border-orange-500/50 shadow-[0_0_12px_rgba(249,115,22,0.3)]';
      case 'Medium': return 'border-yellow-500/50 shadow-[0_0_12px_rgba(234,179,8,0.3)]';
      default: return 'border-white/20';
    }
  };

  const device = scanResult.devices?.[0];
  const topology = scanResult.topologyInfo;

  return (
    <div className="col-span-12 row-span-6 bg-[#0a0f1e] border border-white/10 rounded-2xl p-6 flex flex-col relative overflow-hidden">
      <div className="flex justify-between items-center mb-4 z-10">
        <div>
          <h2 className="text-sm font-bold text-white tracking-wider font-mono flex items-center space-x-2">
            <Share2 className="w-4 h-4 text-cyan-400" />
            <span>{topology?.title || 'External Network Topology'}</span>
          </h2>
          <p className="text-[10px] text-slate-400 font-mono">
            {topology?.subtitle || `Target: ${scanResult.targetIp} | ASN: ${scanResult.asnInfo.asn}`}
          </p>
        </div>
        <span className="px-3 py-1 bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 text-xs font-mono rounded-lg">
          TOPOLOGY LIVE
        </span>
      </div>

      {/* SVG Connection Lines */}
      <svg className="absolute inset-0 w-full h-full pointer-events-none z-0" style={{ top: '80px' }}>
        {/* Line: Internet -> ASN */}
        <line x1="50%" y1="30" x2="50%" y2="100" stroke="rgba(6,182,212,0.3)" strokeWidth="1" strokeDasharray="4 2" />
        {/* Line: ASN -> Prefix */}
        <line x1="50%" y1="100" x2="50%" y2="170" stroke="rgba(6,182,212,0.3)" strokeWidth="1" strokeDasharray="4 2" />
        {/* Line: Prefix -> Target */}
        <line x1="50%" y1="170" x2="50%" y2="240" stroke="rgba(6,182,212,0.4)" strokeWidth="1.5" strokeDasharray="4 2" />
        {/* Lines: Target -> Services */}
        {device?.ports.slice(0, 6).map((port, i) => {
          const total = Math.min(device.ports.length, 6);
          const spread = 300;
          const startX = 50;
          const endX = startX - spread / 2 + (i / (total > 1 ? total - 1 : 1)) * spread;
          return (
            <line
              key={port}
              x1="50%"
              y1="240"
              x2={`${endX}%`}
              y2="330"
              stroke="rgba(6,182,212,0.2)"
              strokeWidth="1"
              strokeDasharray="3 2"
            />
          );
        })}
      </svg>

      {/* Topology Nodes */}
      <div className="flex-1 relative z-10 flex flex-col items-center justify-start pt-2 space-y-0">
        {/* Global Internet Node */}
        <div className="flex flex-col items-center mb-4">
          <div className="w-12 h-12 bg-slate-800/50 border border-slate-500/30 rounded-full flex items-center justify-center shadow-lg">
            <Globe className="w-6 h-6 text-slate-400" />
          </div>
          <span className="mt-1 text-[10px] font-bold text-slate-400 font-mono">Global Internet</span>
        </div>

        {/* ASN Node */}
        <div className="flex flex-col items-center mb-4">
          <div className="w-14 h-14 bg-cyan-500/20 border-2 border-cyan-400 rounded-full flex items-center justify-center shadow-[0_0_20px_rgba(6,182,212,0.4)]">
            <Globe className="w-7 h-7 text-cyan-400" />
          </div>
          <span className="mt-1 text-xs font-bold text-white font-mono">{scanResult.asnInfo.asn}</span>
          <span className="text-[10px] text-cyan-400 font-mono">{scanResult.asnInfo.isp}</span>
        </div>

        {/* BGP Prefix Node */}
        <div className="flex flex-col items-center mb-4">
          <div className="px-4 py-2 bg-emerald-500/10 border border-emerald-500/30 rounded-lg shadow-lg">
            <span className="text-xs font-bold text-emerald-400 font-mono">{scanResult.asnInfo.cidr}</span>
          </div>
          <span className="text-[10px] text-slate-500 font-mono mt-1">BGP Prefix</span>
        </div>

        {/* Target IP Node */}
        <div className="flex flex-col items-center mb-6">
          <div className={`w-16 h-16 bg-slate-900 border-2 rounded-xl flex items-center justify-center shadow-xl transition-all ${getRiskColor(device?.riskLevel || 'Low')}`}>
            <Server className="w-8 h-8 text-cyan-400" />
          </div>
          <span className="mt-1 text-sm font-bold text-white font-mono">{scanResult.targetIp}</span>
          <span className="text-[10px] text-slate-400 font-mono max-w-[200px] text-center truncate">
            {device?.hostname || 'Target Host'}
          </span>
          <span className="text-[10px] font-bold mt-0.5 px-2 py-0.5 rounded bg-white/5 text-slate-300">
            {device?.os || 'Unknown OS'} | {device?.ports?.length || 0} ports
          </span>
        </div>

        {/* Service / Port Nodes */}
        {device && device.ports.length > 0 && (
          <div className="flex flex-wrap justify-center gap-3 max-w-2xl">
            {device.ports.slice(0, 8).map((port, idx) => {
              const service = device.services?.[idx] || `Port ${port}`;
              const isHighRisk = [22, 3389, 445, 135, 554, 37777].includes(port);
              return (
                <div
                  key={`${port}-${idx}`}
                  className={`flex flex-col items-center p-2 bg-slate-900/80 border rounded-lg transition-all hover:scale-105 cursor-default ${
                    isHighRisk ? 'border-red-500/30 hover:border-red-500/60' : 'border-white/10 hover:border-cyan-400/50'
                  }`}
                >
                  <div className={`w-8 h-8 rounded-lg flex items-center justify-center mb-1 ${
                    isHighRisk ? 'bg-red-500/10' : 'bg-cyan-500/10'
                  }`}>
                    {getIcon(device.classification)}
                  </div>
                  <span className={`text-[10px] font-bold font-mono ${isHighRisk ? 'text-red-400' : 'text-cyan-400'}`}>
                    :{port}
                  </span>
                  <span className="text-[8px] text-slate-500 font-mono text-center max-w-[80px] truncate">
                    {service.split('(')[0].trim()}
                  </span>
                </div>
              );
            })}
            {device.ports.length > 8 && (
              <div className="flex flex-col items-center p-2 bg-slate-900/80 border border-white/10 rounded-lg">
                <span className="text-[10px] text-slate-400 font-mono">+{device.ports.length - 8} more</span>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Legend */}
      <div className="flex justify-between items-center text-[10px] text-slate-500 font-mono border-t border-white/10 pt-3 mt-4 z-10">
        <div className="flex space-x-4">
          <span className="flex items-center space-x-1">
            <span className="w-2 h-2 rounded-full bg-cyan-400 inline-block"></span>
            <span>Target IP</span>
          </span>
          <span className="flex items-center space-x-1">
            <span className="w-2 h-2 rounded-full bg-emerald-400 inline-block"></span>
            <span>BGP Prefix</span>
          </span>
          <span className="flex items-center space-x-1">
            <span className="w-2 h-2 rounded-full bg-red-400 inline-block"></span>
            <span>High-Risk Port</span>
          </span>
          <span className="flex items-center space-x-1">
            <span className="w-2 h-2 rounded-full bg-slate-400 inline-block"></span>
            <span>Standard Port</span>
          </span>
        </div>
        <span>Real-time BGP-linked Routing</span>
      </div>
    </div>
  );
};
