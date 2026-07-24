import React from 'react';
import { LayoutDashboard, Globe, Server, Share2, ShieldAlert, Camera, MessageSquareCode, FileText } from 'lucide-react';

export type ActiveTab = 'dashboard' | 'asn' | 'devices' | 'topology' | 'perimeter' | 'iot' | 'chat' | 'reports';

interface SidebarProps {
  activeTab: ActiveTab;
  onTabChange: (tab: ActiveTab) => void;
}

export const Sidebar: React.FC<SidebarProps> = ({ activeTab, onTabChange }) => {
  const navItems = [
    { id: 'dashboard' as const, label: 'Overview', icon: LayoutDashboard },
    { id: 'asn' as const, label: 'ASN Intelligence', icon: Globe },
    { id: 'devices' as const, label: 'Device Matrix', icon: Server },
    { id: 'topology' as const, label: 'Topology Map', icon: Share2 },
    { id: 'perimeter' as const, label: 'Security Perimeter', icon: ShieldAlert },
    { id: 'iot' as const, label: 'IoT & Surveillance', icon: Camera },
    { id: 'chat' as const, label: 'AI Cyber Chat', icon: MessageSquareCode },
    { id: 'reports' as const, label: 'Reports & Export', icon: FileText },
  ];

  return (
    <aside className="w-16 bg-[#0a0f1e] border-r border-white/5 flex flex-col items-center py-6 space-y-6 z-10">
      {navItems.map((item) => {
        const Icon = item.icon;
        const isActive = activeTab === item.id;
        return (
          <button
            key={item.id}
            onClick={() => onTabChange(item.id)}
            title={item.label}
            className={`p-2.5 rounded-lg transition-all relative group cursor-pointer ${
              isActive
                ? 'text-cyan-400 bg-cyan-400/10 border border-cyan-500/30 shadow-[0_0_10px_rgba(6,182,212,0.2)]'
                : 'text-slate-500 hover:text-white hover:bg-white/5'
            }`}
          >
            <Icon className="w-5 h-5" />
            <span className="absolute left-16 bg-[#0a0f1e] text-white text-xs font-mono px-2.5 py-1 rounded border border-white/10 shadow-xl opacity-0 group-hover:opacity-100 pointer-events-none transition-opacity whitespace-nowrap z-50">
              {item.label}
            </span>
          </button>
        );
      })}

      <div className="mt-auto mb-2 p-2 text-slate-600">
        <div className="w-5 h-5 border border-dashed border-current rounded-sm"></div>
      </div>
    </aside>
  );
};
