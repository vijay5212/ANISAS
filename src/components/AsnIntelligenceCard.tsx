import React from 'react';
import { AsnIntelligence } from '../types';

interface AsnIntelligenceCardProps {
  asnInfo: AsnIntelligence;
  aiSynopsis: string;
}

export const AsnIntelligenceCard: React.FC<AsnIntelligenceCardProps> = ({ asnInfo, aiSynopsis }) => {
  return (
    <section className="col-span-8 row-span-2 bg-white/5 backdrop-blur-md rounded-2xl border border-white/10 p-5 overflow-hidden flex flex-col justify-between">
      <h3 className="text-xs font-bold text-slate-400 uppercase tracking-widest mb-3">
        Intelligence: Infrastructure & ASN
      </h3>
      
      <div className="grid grid-cols-3 gap-6 flex-1 items-start">
        <div className="space-y-3">
          <div>
            <label className="text-[10px] text-slate-500 uppercase block mb-0.5 font-mono">ASN Identification</label>
            <div className="text-sm font-semibold text-white font-mono">{asnInfo.asn}</div>
            <div className="text-[11px] text-cyan-400 font-medium">{asnInfo.org}</div>
          </div>
          <div>
            <label className="text-[10px] text-slate-500 uppercase block mb-0.5 font-mono">ISP Backbone</label>
            <div className="text-sm font-semibold text-white">{asnInfo.isp}</div>
          </div>
          {asnInfo.timezone && (
            <div>
              <label className="text-[10px] text-slate-500 uppercase block mb-0.5 font-mono">Timezone</label>
              <div className="text-[11px] text-slate-300 font-mono">{asnInfo.timezone}</div>
            </div>
          )}
        </div>

        <div className="space-y-3">
          <div>
            <label className="text-[10px] text-slate-500 uppercase block mb-0.5 font-mono">Geographic Origin</label>
            <div className="text-sm font-semibold text-white">{asnInfo.country}</div>
            <div className="text-[11px] text-slate-400">{asnInfo.city}, {asnInfo.region}</div>
          </div>
          <div>
            <label className="text-[10px] text-slate-500 uppercase block mb-0.5 font-mono">NetRange Scope</label>
            <div className="text-sm font-mono text-cyan-300">{asnInfo.cidr}</div>
          </div>
          {asnInfo.lat && asnInfo.lon ? (
            <div>
              <label className="text-[10px] text-slate-500 uppercase block mb-0.5 font-mono">Coordinates</label>
              <div className="text-[11px] text-slate-300 font-mono">{asnInfo.lat.toFixed(4)}, {asnInfo.lon.toFixed(4)}</div>
            </div>
          ) : null}
        </div>

        <div className="bg-[#0a0f1e] rounded-xl border border-white/10 p-4 h-full flex flex-col justify-between shadow-inner">
          <div className="text-[10px] text-cyan-400 font-mono font-bold flex items-center justify-between">
            <span>AI_SYNOPSIS_EXECUTIVE</span>
            <span className="text-[9px] px-1.5 py-0.5 bg-cyan-500/20 rounded text-cyan-300">LIVE</span>
          </div>
          <p className="text-[11px] leading-relaxed italic text-slate-300 my-1 overflow-hidden line-clamp-4">
            "{aiSynopsis}"
          </p>
          <div className="text-[9px] text-slate-500 font-mono">
            Routing: {asnInfo.routing}
          </div>
        </div>
      </div>

      {asnInfo.peerNetworks && asnInfo.peerNetworks.length > 0 && (
        <div className="mt-3 pt-3 border-t border-white/10">
          <span className="text-[10px] text-slate-500 uppercase font-mono">Upstream Peers:</span>
          <div className="flex flex-wrap gap-1.5 mt-1">
            {asnInfo.peerNetworks.slice(0, 5).map((peer, i) => (
              <span key={i} className="px-2 py-0.5 bg-cyan-500/10 text-cyan-300 text-[9px] rounded font-mono">
                {peer}
              </span>
            ))}
          </div>
        </div>
      )}
    </section>
  );
};
