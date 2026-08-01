import { useEffect, useState } from 'react'

export function useAsync(loader, deps = []) {
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const [loading, setLoading] = useState(true)

  const reload = () => {
    let cancelled = false
    setLoading(true)
    setError(null)
    Promise.resolve()
      .then(loader)
      .then((result) => {
        if (!cancelled) setData(result)
      })
      .catch((err) => {
        if (!cancelled) setError(err)
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }

  useEffect(() => reload(), deps)

  return { data, error, loading, reload }
}
