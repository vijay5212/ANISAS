import React from 'react';
import { AlertTriangle, ShieldCheck, Zap } from 'lucide-react';
import { ScanResult } from '../types';

interface ThreatAnalysisCardProps {
  scanResult: ScanResult;
}

export const ThreatAnalysisCard: React.FC<ThreatAnalysisCardProps> = ({ scanResult }) => {
  const { riskIndex, highRiskCount, exposurePercentage } = scanResult;
  // exposurePercentage can be 0-1 (old) or 0-100 (new); normalize
  const displayExposure = exposurePercentage > 1 ? exposurePercentage : exposurePercentage * 100;

  const getStatusBadge = (score: number) => {
    if (score > 70) return { label: 'CRITICAL', color: 'bg-red-500/20 text-red-400 border-red-500/30' };
    if (score > 40) return { label: 'ELEVATED', color: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30' };
    return { label: 'STABLE', color: 'bg-emerald-500/20 text-emerald-400 border-emerald-500/30' };
  };

  const status = getStatusBadge(riskIndex);

  return (
    <section className="col-span-4 row-span-2 bg-white/5 backdrop-blur-md rounded-2xl border border-white/10 p-5 flex flex-col justify-between">
      <div className="flex justify-between items-start mb-2">
        <h3 className="text-xs font-bold text-slate-400 uppercase tracking-widest flex items-center space-x-1.5">
          <Zap className="w-3.5 h-3.5 text-cyan-400" />
          <span>Threat Analysis</span>
        </h3>
        <span className={`px-2 py-0.5 text-[10px] rounded border font-mono font-semibold ${status.color}`}>
          {status.label}
        </span>
      </div>

      <div className="flex-1 flex items-center justify-center relative my-2">
        <div className="w-32 h-32 rounded-full border-[10px] border-slate-800 flex items-center justify-center shadow-inner">
          <div className="text-center">
            <div className="text-4xl font-bold text-white tracking-tight">{riskIndex}</div>
            <div className="text-[8px] text-slate-500 uppercase tracking-widest font-mono">Risk Index</div>
          </div>
        </div>
        {/* Gauge stroke simulation based on riskIndex */}
        <div 
          className="absolute w-32 h-32 rounded-full border-[10px] border-cyan-400 border-t-transparent border-l-transparent transition-transform duration-700"
          style={{ transform: `rotate(${Math.min((riskIndex / 100) * 270 - 45, 225)}deg)` }}
        />
      </div>

      <div className="grid grid-cols-2 gap-3 mt-2">
        <div className="p-3 bg-white/5 rounded-lg border border-white/5 flex flex-col justify-between">
          <div className="text-[10px] text-slate-500 font-mono uppercase flex items-center space-x-1">
            <AlertTriangle className="w-3 h-3 text-yellow-400 inline" />
            <span>Vulnerabilities</span>
          </div>
          <div className="text-lg font-mono text-cyan-400 font-bold mt-1">
            {highRiskCount} High/Crit
          </div>
        </div>

        <div className="p-3 bg-white/5 rounded-lg border border-white/5 flex flex-col justify-between">
          <div className="text-[10px] text-slate-500 font-mono uppercase flex items-center space-x-1">
            <ShieldCheck className="w-3 h-3 text-emerald-400 inline" />
            <span>Exposure Rate</span>
          </div>
          <div className="text-lg font-mono text-white font-bold mt-1">
            {displayExposure.toFixed(1)}%
          </div>
        </div>
      </div>
    </section>
  );
};
