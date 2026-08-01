export function ErrorBanner({ error }) {
  if (!error) return null
  const hint =
    error.status === 401
      ? ' Set an API key under Settings (X-API-Key).'
      : ''
  return (
    <div className="err" role="alert">
      {error.message || String(error)}
      {hint}
    </div>
  )
}
