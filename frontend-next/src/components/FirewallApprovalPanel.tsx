'use client';

import React, { useState } from 'react';
import { PendingOsAction } from '@/lib/types';
import { ShieldCheck, TriangleAlert } from 'lucide-react';

interface Props {
  mode: 'off' | 'dry_run' | 'armed';
  pending: PendingOsAction[];
  onConfirm: (token: string, ip: string) => Promise<unknown>;
  onReject: (token: string) => Promise<unknown>;
}

/** Shown only when the optional real OS firewall mode is enabled. Nothing runs without typing the IP. */
export function FirewallApprovalPanel({ mode, pending, onConfirm, onReject }: Props) {
  const [typed, setTyped] = useState<Record<string, string>>({});
  const [msg, setMsg] = useState<string>('');
  if (mode === 'off') return null;

  return (
    <div className="mb-4 bg-obsidian-950/80 border border-amber-500/40 rounded-md p-3.5 font-mono text-xs">
      <div className="flex items-center gap-2 font-bold uppercase text-amber-300 pb-1.5 border-b border-amber-500/20">
        <TriangleAlert className="w-4 h-4" />
        Real firewall: {mode === 'dry_run' ? 'DRY-RUN (commands are only displayed)' : 'ARMED (commands will run)'} - manual approval required
      </div>
      {pending.length === 0 ? (
        <div className="py-2 text-slate-500">No pending OS-firewall requests.</div>
      ) : (
        pending.map((p) => (
          <div key={p.token} className="py-2 border-b border-slate-800 space-y-1">
            <div className="text-slate-200">Block <b className="text-red-300">{p.ip}</b> <span className="text-slate-500">({p.reason}) · expires in {p.expires_in}s</span></div>
            <code className="block bg-slate-950 p-1.5 rounded text-[11px] text-cyan-300 break-all">{p.command}</code>
            <div className="flex gap-2 items-center">
              <input
                value={typed[p.token] ?? ''}
                onChange={(e) => setTyped({ ...typed, [p.token]: e.target.value })}
                placeholder={`type ${p.ip} to confirm`}
                className="bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-200 w-52"
              />
              <button
                disabled={(typed[p.token] ?? '').trim() !== p.ip}
                onClick={async () => { const r = (await onConfirm(p.token, typed[p.token])) as { detail?: unknown; status?: string } | undefined; setMsg(JSON.stringify(r?.detail ?? r?.status ?? '')); }}
                className="px-2 py-1 rounded border border-emerald-500/50 text-emerald-300 disabled:opacity-30 flex items-center gap-1"
              >
                <ShieldCheck className="w-3 h-3" /> CONFIRM
              </button>
              <button onClick={() => onReject(p.token)} className="px-2 py-1 rounded border border-slate-600 text-slate-300">REJECT</button>
            </div>
          </div>
        ))
      )}
      {msg && <div className="pt-1 text-[10px] text-slate-400 break-all">{msg}</div>}
    </div>
  );
}
