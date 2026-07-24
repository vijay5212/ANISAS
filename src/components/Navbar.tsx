import React, { useState } from 'react';
import { Shield, Play, Loader2, Cpu, HardDrive, Network } from 'lucide-react';
import { SystemTelemetry } from '../types';

interface NavbarProps {
  onStartScan: (ip: string) => void;
  isScanning: boolean;
  telemetry: SystemTelemetry;
  currentIp: string;
}

export const Navbar: React.FC<NavbarProps> = ({ onStartScan, isScanning, telemetry, currentIp }) => {
  const [inputIp, setInputIp] = useState(currentIp || '8.8.8.8');

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (inputIp.trim()) {
      onStartScan(inputIp.trim());
    }
  };

  return (
    <nav className="flex items-center justify-between px-6 py-3 bg-[#0a0f1e] border-b border-white/10 shadow-2xl z-20">
      <div className="flex items-center space-x-4">
        <div className="w-8 h-8 bg-cyan-500 rounded flex items-center justify-center shadow-[0_0_15px_rgba(6,182,212,0.5)]">
          <Shield className="w-5 h-5 text-slate-900 stroke-[2.5]" />
        </div>
        <span className="text-xl font-bold tracking-tighter text-white">
          ANISAS <span className="text-cyan-400 font-light">CORE</span>
        </span>
      </div>

      <div className="flex items-center flex-1 max-w-xl mx-8">
        <form onSubmit={handleSubmit} className="relative w-full flex items-center">
          <input
            type="text"
            value={inputIp}
            onChange={(e) => setInputIp(e.target.value)}
            placeholder="Enter Public IP (e.g. 8.8.8.8, 1.1.1.1, 9.9.9.9)"
            className="w-full bg-[#1e293b]/50 border border-white/10 rounded-lg pl-4 pr-32 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500/50 transition-all font-mono"
            disabled={isScanning}
          />
          <button
            type="submit"
            disabled={isScanning}
            className="absolute right-1.5 bg-cyan-500 text-slate-900 font-bold px-4 py-1 rounded-md text-xs hover:bg-cyan-400 active:scale-95 transition-all flex items-center space-x-1.5 disabled:opacity-50 disabled:cursor-not-allowed shadow-[0_0_10px_rgba(6,182,212,0.3)]"
          >
            {isScanning ? (
              <>
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                <span>SCANNING...</span>
              </>
            ) : (
              <>
                <Play className="w-3.5 h-3.5 fill-current" />
                <span>START SCAN</span>
              </>
            )}
          </button>
        </form>
      </div>

      <div className="flex items-center space-x-6 text-[10px] font-mono">
        <div className="flex flex-col items-end">
          <span className="text-slate-500 uppercase flex items-center space-x-1">
            <Cpu className="w-3 h-3 inline text-slate-400" />
            <span>CPU LOAD</span>
          </span>
          <span className="text-cyan-400 font-semibold">{telemetry.cpuLoad.toFixed(1)}%</span>
        </div>
        <div className="flex flex-col items-end">
          <span className="text-slate-500 uppercase flex items-center space-x-1">
            <HardDrive className="w-3 h-3 inline text-slate-400" />
            <span>MEM USAGE</span>
          </span>
          <span className="text-cyan-400 font-semibold">{telemetry.memUsage}</span>
        </div>
        <div className="flex flex-col items-end">
          <span className="text-slate-500 uppercase flex items-center space-x-1">
            <Network className="w-3 h-3 inline text-slate-400" />
            <span>THREADS</span>
          </span>
          <span className="text-cyan-400 font-semibold">{telemetry.threads}</span>
        </div>
      </div>
    </nav>
  );
};
