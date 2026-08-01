import { useState } from 'react'
import { ReposApi } from '../api/client'
import { useAsync } from '../hooks/useAsync'
import { PageHeader } from '../components/PageHeader'
import { DataTable } from '../components/DataTable'
import { ErrorBanner } from '../components/ErrorBanner'

export function ReposPage() {
  const { data, error, reload } = useAsync(() => ReposApi.list(), [])
  const [target, setTarget] = useState('')
  const [provider, setProvider] = useState('filesystem')
  const [org, setOrg] = useState('')
  const [token, setToken] = useState('')
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState(null)
  const [actionErr, setActionErr] = useState(null)

  async function discover(e) {
    e.preventDefault()
    setBusy(true)
    setActionErr(null)
    setMsg(null)
    try {
      let res
      if (provider === 'filesystem') {
        res = await ReposApi.discover(target)
      } else if (provider === 'github') {
        res = await ReposApi.discoverGitHub({ org: org || target, token })
      } else if (provider === 'gitlab') {
        res = await ReposApi.discoverGitLab({ group: org || target, token })
      } else if (provider === 'bitbucket') {
        res = await ReposApi.discoverBitbucket({ workspace: org || target, token })
      } else {
        res = await ReposApi.discoverAzure({ org: org || target, token })
      }
      setMsg(`Discovered ${res.repositoriesFound ?? res.count ?? JSON.stringify(res)}`)
      reload()
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  async function scanRepo(id) {
    setBusy(true)
    setActionErr(null)
    try {
      await ReposApi.scan(id, { wait: false })
      setMsg('Scan queued')
    } catch (err) {
      setActionErr(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <PageHeader
        title="Repositories"
        subtitle="Discover polyglot repos from filesystem or VCS providers."
        actions={<button className="btn" type="button" onClick={reload}>Refresh</button>}
      />
      <ErrorBanner error={error || actionErr} />
      {msg ? <p className="muted">{msg}</p> : null}
      <section className="panel">
        <div className="panel-head">
          <h2>Discover</h2>
          <p>Local path or cloud org/group</p>
        </div>
        <form onSubmit={discover} className="form-grid">
          <div className="field">
            <label htmlFor="provider">Provider</label>
            <select id="provider" value={provider} onChange={(e) => setProvider(e.target.value)}>
              <option value="filesystem">Filesystem</option>
              <option value="github">GitHub</option>
              <option value="gitlab">GitLab</option>
              <option value="bitbucket">Bitbucket</option>
              <option value="azure">Azure DevOps</option>
            </select>
          </div>
          {provider === 'filesystem' ? (
            <div className="field">
              <label htmlFor="repo-target">Path</label>
              <input id="repo-target" required value={target} onChange={(e) => setTarget(e.target.value)} placeholder="/Users/…/projects" />
            </div>
          ) : (
            <>
              <div className="field">
                <label htmlFor="org">Org / group / workspace</label>
                <input id="org" required value={org} onChange={(e) => setOrg(e.target.value)} />
              </div>
              <div className="field">
                <label htmlFor="token">Token (optional if env set)</label>
                <input id="token" className="mono" value={token} onChange={(e) => setToken(e.target.value)} autoComplete="off" />
              </div>
            </>
          )}
          <div className="field" style={{ justifyContent: 'end' }}>
            <label>&nbsp;</label>
            <button className="btn btn-primary" type="submit" disabled={busy}>Discover</button>
          </div>
        </form>
      </section>
      <DataTable
        rows={data || []}
        columns={[
          { key: 'name', label: 'Name' },
          { key: 'provider', label: 'Provider' },
          { key: 'languages', label: 'Languages', render: (r) => <span className="mono">{r.languages || '—'}</span> },
          { key: 'ecosystems', label: 'Ecosystems', render: (r) => <span className="mono">{r.ecosystems || '—'}</span> },
          { key: 'localPath', label: 'Path', render: (r) => <span className="mono">{r.localPath || r.cloneUrl || '—'}</span> },
          {
            key: 'actions',
            label: '',
            render: (r) => (
              <button className="btn" type="button" disabled={busy} onClick={(e) => { e.stopPropagation(); scanRepo(r.id) }}>
                Scan
              </button>
            ),
          },
        ]}
      />
    </>
  )
}
