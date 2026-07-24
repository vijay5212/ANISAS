import React, { useEffect, useRef } from 'react';
import { LiveLog } from '../types';

interface LiveLogsTerminalProps {
  logs: LiveLog[];
}

export const LiveLogsTerminal: React.FC<LiveLogsTerminalProps> = ({ logs }) => {
  const logContainerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (logContainerRef.current) {
      logContainerRef.current.scrollTop = logContainerRef.current.scrollHeight;
    }
  }, [logs]);

  const getLogModuleColor = (module: string) => {
    switch (module) {
      case 'MODULE_ASN': return 'text-cyan-400';
      case 'MODULE_SCAN': return 'text-yellow-400';
      case 'MODULE_OS': return 'text-emerald-400';
      case 'MODULE_VULN': return 'text-red-400';
      case 'MODULE_AI': return 'text-blue-400';
      default: return 'text-purple-400';
    }
  };

  return (
    <section className="col-span-5 row-span-2 bg-[#050814] rounded-2xl border border-white/10 p-4 font-mono text-[10px] overflow-hidden flex flex-col">
      <div className="flex justify-between items-center mb-2 text-slate-500 border-b border-white/10 pb-2">
        <span className="font-bold tracking-wider">LIVE_SYSTEM_TELEMETRY</span>
        <span className="animate-pulse text-cyan-400 font-semibold flex items-center space-x-1">
          <span className="w-1.5 h-1.5 rounded-full bg-cyan-400"></span>
          <span>RECORDING</span>
        </span>
      </div>

      <div ref={logContainerRef} className="flex-1 overflow-y-auto space-y-1.5 opacity-90 pr-1">
        {logs.map((log) => (
          <p key={log.id} className="leading-tight">
            <span className="text-slate-600">[{log.timestamp}]</span>{' '}
            <span className={`font-semibold ${getLogModuleColor(log.module)}`}>
              {log.module}:
            </span>{' '}
            <span className="text-slate-300">{log.message}</span>
          </p>
        ))}
      </div>
    </section>
  );
};
