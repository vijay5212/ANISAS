import React from 'react';
import { SecurityPerimeter } from '../types';

interface AiPerceptionCardProps {
  perimeter: SecurityPerimeter;
  perceptionText: string;
}

export const AiPerceptionCard: React.FC<AiPerceptionCardProps> = ({ perimeter, perceptionText }) => {
  return (
    <section className="col-span-5 row-span-2 bg-gradient-to-br from-cyan-950/20 to-slate-900/50 backdrop-blur-md rounded-2xl border border-cyan-500/20 p-5 flex flex-col justify-between">
      <div className="flex items-center justify-between mb-2">
        <div className="flex items-center space-x-2">
          <div className="w-2.5 h-2.5 bg-cyan-400 rounded-full animate-pulse shadow-[0_0_8px_rgba(6,182,212,0.8)]"></div>
          <h3 className="text-xs font-bold text-white uppercase tracking-widest">AI Perception Engine</h3>
        </div>
        <span className="text-[10px] text-cyan-400 font-mono font-bold">CONFIDENCE: {perimeter.confidenceScore}%</span>
      </div>

      <div className="space-y-2 my-1">
        <div className="flex items-center justify-between text-[11px] font-mono">
          <span className="text-slate-400">WAF Detection</span>
          <span className="text-cyan-300 font-semibold">{perimeter.wafProduct}</span>
        </div>
        <div className="flex items-center justify-between text-[11px] font-mono">
          <span className="text-slate-400">IDS/IPS Signal</span>
          <span className="text-emerald-400 font-semibold">{perimeter.idsIpsSignal}</span>
        </div>

        <div className="w-full bg-white/5 h-1.5 rounded-full overflow-hidden">
          <div className="bg-cyan-500 h-full w-3/4 animate-pulse"></div>
        </div>
      </div>

      <div className="p-3 bg-cyan-400/5 rounded border border-cyan-500/10 mt-1 shadow-inner">
        <p className="text-[10px] text-cyan-200 leading-relaxed italic">
          "{perceptionText}"
        </p>
      </div>
    </section>
  );
};
