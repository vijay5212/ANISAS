import React from 'react';
import { Device, RiskLevel } from '../types';

interface DeviceMatrixTableProps {
  devices: Device[];
  onSelectDevice?: (device: Device) => void;
}

export const DeviceMatrixTable: React.FC<DeviceMatrixTableProps> = ({ devices, onSelectDevice }) => {
  const getRiskBadge = (risk: RiskLevel) => {
    switch (risk) {
      case 'Critical':
        return <span className="text-red-400 font-bold px-2 py-0.5 bg-red-500/10 rounded border border-red-500/20">Critical</span>;
      case 'High':
        return <span className="text-orange-400 font-bold px-2 py-0.5 bg-orange-500/10 rounded border border-orange-500/20">High</span>;
      case 'Medium':
        return <span className="text-yellow-400 font-medium px-2 py-0.5 bg-yellow-500/10 rounded border border-yellow-500/20">Med</span>;
      case 'Low':
      default:
        return <span className="text-emerald-400 font-medium px-2 py-0.5 bg-emerald-500/10 rounded border border-emerald-500/20">Low</span>;
    }
  };

  return (
    <section className="col-span-7 row-span-4 bg-white/5 backdrop-blur-md rounded-2xl border border-white/10 flex flex-col overflow-hidden">
      <div className="px-5 py-3 border-b border-white/10 flex justify-between items-center bg-white/5">
        <h3 className="text-xs font-bold text-slate-400 uppercase tracking-widest">Active Device Matrix</h3>
        <div className="flex space-x-2 items-center text-[10px] text-slate-400 font-mono">
          <span>HOSTS: {devices.length}</span>
          <div className="w-2 h-2 rounded-full bg-cyan-400 animate-ping"></div>
        </div>
      </div>

      <div className="flex-1 overflow-auto">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="text-[10px] uppercase text-slate-500 tracking-tighter bg-white/5 sticky top-0 backdrop-blur-md">
              <th className="px-5 py-2.5 font-medium">Address</th>
              <th className="px-5 py-2.5 font-medium">MAC Address</th>
              <th className="px-5 py-2.5 font-medium">Classification</th>
              <th className="px-5 py-2.5 font-medium">OS / Kernel</th>
              <th className="px-5 py-2.5 font-medium">Ports</th>
              <th className="px-5 py-2.5 font-medium">Risk</th>
            </tr>
          </thead>
          <tbody className="text-xs font-mono">
            {devices.map((device, idx) => (
              <tr
                key={`${device.ip}-${idx}`}
                onClick={() => onSelectDevice && onSelectDevice(device)}
                className="border-b border-white/5 hover:bg-cyan-500/10 cursor-pointer transition-colors group"
              >
                <td className="px-5 py-3 text-cyan-400 font-semibold group-hover:underline">
                  {device.ip}
                </td>
                <td className="px-5 py-3">
                  {device.macAddress ? (
                    <div>
                      <span className="text-emerald-400 font-semibold">{device.macAddress}</span>
                      {device.macSource && (
                        <div className="text-[9px] text-slate-500 mt-0.5">{device.macSource}</div>
                      )}
                    </div>
                  ) : (
                    <span className="text-slate-600 italic text-[10px]">Not available (Layer 2)</span>
                  )}
                </td>
                <td className="px-5 py-3 text-white font-medium">
                  {device.classification}
                  {device.vendor && <div className="text-[10px] text-slate-500 font-normal truncate max-w-[120px]">{device.vendor}</div>}
                </td>
                <td className="px-5 py-3 text-slate-400 truncate max-w-[150px]" title={device.os}>
                  {device.os}
                </td>
                <td className="px-5 py-3 text-slate-300">
                  {device.ports.join(', ')}
                </td>
                <td className="px-5 py-3">{getRiskBadge(device.riskLevel)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
};
