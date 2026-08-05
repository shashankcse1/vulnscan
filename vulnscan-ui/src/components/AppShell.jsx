import { useEffect, useState } from 'react'
import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import { clearSession, getSession, onSessionChange } from '../api/client'

const links = [
  { to: '/', label: 'Overview', end: true },
  { to: '/scans', label: 'Scans' },
  { to: '/findings', label: 'Findings' },
  { to: '/repos', label: 'Repositories' },
  { to: '/apps', label: 'Applications' },
  { to: '/portfolio', label: 'Portfolio' },
  { to: '/registries', label: 'Registries' },
  { to: '/zero-trust', label: 'Zero Trust' },
  { to: '/team', label: 'Team' },
  { to: '/edr', label: 'EDR' },
  { to: '/inventory', label: 'Inventory' },
  { to: '/issues', label: 'Issues' },
  { to: '/access', label: 'Access' },
  { to: '/posture', label: 'Posture' },
  { to: '/asm', label: 'ASM' },
  { to: '/advanced', label: 'Advanced' },
  { to: '/forty', label: 'Forty' },
  { to: '/twenty', label: 'Twenty' },
  { to: '/next20', label: 'Next-20' },
  { to: '/plus20', label: 'Plus-20' },
  { to: '/leadership', label: 'Leadership' },
  { to: '/leadership/depth', label: 'Leaders Depth' },
  { to: '/detect', label: 'Detect' },
  { to: '/runtime', label: 'Runtime' },
  { to: '/risk', label: 'Risk & SLA' },
  { to: '/compliance', label: 'Compliance' },
  { to: '/eu-compliance', label: 'EU Compliance' },
  { to: '/eu-compliance/proof', label: 'EU Proof' },
  { to: '/mssp', label: 'MSSP Portal' },
  { to: '/iast', label: 'IAST' },
  { to: '/schedules', label: 'Schedules' },
  { to: '/audit', label: 'Audit' },
  { to: '/settings', label: 'Settings' },
]

export function AppShell() {
  const nav = useNavigate()
  const [session, setSession] = useState(getSession())

  useEffect(() => onSessionChange(setSession), [])

  useEffect(() => {
    const onUnauth = () => nav('/settings')
    window.addEventListener('vulnscan:unauthorized', onUnauth)
    return () => window.removeEventListener('vulnscan:unauthorized', onUnauth)
  }, [nav])

  const authLabel = session.apiKey
    ? `key · ${session.apiKey.slice(0, 4)}…`
    : session.bearer
      ? `sso · ${(session.subject || 'user').slice(0, 18)}`
      : 'no credentials'

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">
            <span>VulnScan</span>
          </div>
          <div className="brand-sub">Team control plane for scans, findings, and posture.</div>
        </div>
        <nav className="nav">
          {links.map((l) => (
            <NavLink key={l.to} to={l.to} end={l.end}>
              {l.label}
            </NavLink>
          ))}
        </nav>
        <div className="session-chip mono">
          <div>{authLabel}</div>
          {session.role ? <div>{session.role}</div> : null}
          {session.tenantId ? <div>tenant {session.tenantId.slice(0, 8)}</div> : null}
          {(session.apiKey || session.bearer) ? (
            <button
              type="button"
              className="btn"
              style={{ marginTop: '0.5rem', width: '100%' }}
              onClick={() => { clearSession(); nav('/settings') }}
            >
              Sign out
            </button>
          ) : null}
        </div>
      </aside>
      <main className="main">
        <Outlet />
      </main>
    </div>
  )
}
