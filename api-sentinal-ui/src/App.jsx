import React, { useState } from 'react';
import { mockEvents } from './mockData';
import { Shield, Cpu, Activity, EyeOff } from 'lucide-react';

export default function App() {
  const [events] = useState(mockEvents);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-6 font-mono">
      {/* Header */}
      <header className="flex justify-between items-center pb-6 border-b border-slate-800">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2 text-cyan-400">
            <Shield className="h-7 w-7" /> API-SENTINEL Dashboard
          </h1>
          <p className="text-xs text-slate-400 mt-1">Runtime BOLA & Shadow API Detection Engine</p>
        </div>
        <div className="flex items-center gap-3 bg-slate-900 px-4 py-2 rounded-lg border border-emerald-500/30">
          <Cpu className="h-5 w-5 text-emerald-400 animate-pulse" />
          <span className="text-xs text-emerald-400 font-semibold">eBPF Kernel Protection: ACTIVE</span>
        </div>
      </header>

      {/* Metric Cards */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4 my-6">
        <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
          <span className="text-xs text-slate-400">Total Ingested Events</span>
          <p className="text-2xl font-bold text-slate-100 mt-1">{events.length}</p>
        </div>
        <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
          <span className="text-xs text-slate-400">Avg eBPF Latency Overhead</span>
          <p className="text-2xl font-bold text-emerald-400 mt-1">1.35 ms <span className="text-xs text-slate-500">(Target &lt; 5ms)</span></p>
        </div>
        <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
          <span className="text-xs text-slate-400">Detected Shadow / Zombie APIs</span>
          <p className="text-2xl font-bold text-amber-400 mt-1">1 Endpoint</p>
        </div>
        <div className="bg-slate-900 border border-slate-800 p-4 rounded-xl">
          <span className="text-xs text-slate-400">Blocked Attacks (BOLA)</span>
          <p className="text-2xl font-bold text-rose-500 mt-1">1 Attack</p>
        </div>
      </div>

      {/* Live Threat Feed Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
        <h2 className="text-lg font-semibold text-slate-200 mb-4 flex items-center gap-2">
          <Activity className="h-5 w-5 text-cyan-400" /> Real-Time Telemetry & Threat Feed
        </h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs text-slate-300">
            <thead className="bg-slate-950 text-slate-400 uppercase border-b border-slate-800">
              <tr>
                <th className="p-3">Time</th>
                <th className="p-3">Source IP</th>
                <th className="p-3">User ID</th>
                <th className="p-3">Method & Endpoint</th>
                <th className="p-3">PII Masked Payload</th>
                <th className="p-3">OWASP Category</th>
                <th className="p-3">Status</th>
                <th className="p-3">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {events.map((evt) => (
                <tr key={evt.id} className="hover:bg-slate-800/50">
                  <td className="p-3">{evt.timestamp}</td>
                  <td className="p-3 font-semibold text-cyan-300">{evt.src_ip}</td>
                  <td className="p-3">{evt.user_id}</td>
                  <td className="p-3">
                    <span className="px-1.5 py-0.5 rounded bg-slate-800 text-cyan-400 font-bold mr-2">{evt.method}</span>
                    {evt.endpoint}
                  </td>
                  <td className="p-3 text-slate-400 flex items-center gap-1">
                    <EyeOff className="h-3.5 w-3.5 text-amber-400 inline" /> {evt.payload_masked}
                  </td>
                  <td className="p-3">
                    {evt.security_analysis.owasp_category !== "None" ? (
                      <span className="text-rose-400 font-medium">{evt.security_analysis.owasp_category}</span>
                    ) : (
                      <span className="text-slate-500">None</span>
                    )}
                  </td>
                  <td className="p-3">
                    {evt.security_analysis.inventory_status === 'SHADOW_API' && (
                      <span className="px-2 py-1 rounded bg-rose-500/20 text-rose-400 border border-rose-500/30">SHADOW API</span>
                    )}
                    {evt.security_analysis.inventory_status === 'VERIFIED' && (
                      <span className="px-2 py-1 rounded bg-emerald-500/20 text-emerald-400 border border-emerald-500/30">VERIFIED</span>
                    )}
                  </td>
                  <td className="p-3">
                    {evt.security_analysis.enforcement_action === 'DROPPED_BY_EBPF_KERNEL' ? (
                      <span className="px-2 py-1 rounded bg-rose-600 text-white font-bold animate-pulse">DROPPED (KERNEL)</span>
                    ) : (
                      <span className="text-slate-400">{evt.security_analysis.enforcement_action}</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
