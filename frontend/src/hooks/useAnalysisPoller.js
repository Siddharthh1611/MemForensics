import { useState, useEffect, useRef, useCallback } from 'react'
import { getAnalysis } from '../services/api'

const TERMINAL_STATUSES = new Set(['completed', 'failed', 'partial'])

/**
 * useAnalysisPoller - polls analysis status until terminal state.
 * @param {string} taskId - analysis task ID to poll
 * @param {number} interval - poll interval in ms (default 3000)
 * @returns { data, loading, error, status, refetch }
 */
export function useAnalysisPoller(taskId, interval = 3000) {
  const [data, setData]       = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError]     = useState(null)
  const timerRef              = useRef(null)
  const activeRef             = useRef(true)

  const fetchOnce = useCallback(async () => {
    if (!taskId || !activeRef.current) return
    try {
      const res = await getAnalysis(taskId)
      if (!activeRef.current) return
      setData(res.data)
      setError(null)
      // Stop polling when terminal status reached
      if (TERMINAL_STATUSES.has(res.data?.status)) {
        clearInterval(timerRef.current)
      }
    } catch (err) {
      if (activeRef.current) setError(err.message)
    }
  }, [taskId])

  useEffect(() => {
    if (!taskId) return
    activeRef.current = true
    setLoading(true)
    setData(null)
    setError(null)

    fetchOnce().finally(() => setLoading(false))
    timerRef.current = setInterval(fetchOnce, interval)

    return () => {
      activeRef.current = false
      clearInterval(timerRef.current)
    }
  }, [taskId, interval, fetchOnce])

  return { data, loading, error, status: data?.status, refetch: fetchOnce }
}

export default useAnalysisPoller
