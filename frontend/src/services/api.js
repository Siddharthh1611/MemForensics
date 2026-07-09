import axios from 'axios'

const API_BASE = import.meta.env.VITE_API_URL || '/api/v1'

const api = axios.create({
  baseURL: API_BASE,
  timeout: 30000,
})

// Request interceptor - log in dev
api.interceptors.request.use(config => {
  if (import.meta.env.DEV) console.log(`[API] ${config.method?.toUpperCase()} ${config.url}`)
  return config
})

// Response interceptor - normalize errors
api.interceptors.response.use(
  res => res,
  err => {
    const message = err.response?.data?.detail || err.message || 'API error'
    return Promise.reject(new Error(message))
  }
)

// ── Upload ──────────────────────────────────────────────────────────────────

export const uploadDump = (file, onProgress) => {
  const form = new FormData()
  form.append('file', file)
  return api.post('/upload', form, {
    headers: { 'Content-Type': 'multipart/form-data' },
    onUploadProgress: e => {
      if (onProgress) {
        // e.total may be 0/undefined for very large files — fall back to bytes sent
        const pct = e.total
          ? Math.round((e.loaded * 100) / e.total)
          : Math.min(99, Math.round((e.loaded / (1024 ** 3)) * 5)) // rough % from GB sent
        onProgress(pct, e.loaded)
      }
    },
    timeout: 0,          // No timeout — 16 GB uploads can take many minutes
    maxContentLength: Infinity,
    maxBodyLength: Infinity,
  })
}

export const getUploadInfo = fileId => api.get(`/upload/${fileId}`)

// ── Analysis ────────────────────────────────────────────────────────────────

export const startAnalysis = (fileId, mode = 'hybrid') =>
  api.post('/analysis', { file_id: fileId, mode })

export const getAnalysis = taskId => api.get(`/analysis/${taskId}`)

export const getAnalysisSummary = taskId => api.get(`/analysis/${taskId}/summary`)

export const listAnalyses = (params = {}) => api.get('/analyses', { params })

export const deleteAnalysis = taskId => api.delete(`/analysis/${taskId}`)

// ── Reports ─────────────────────────────────────────────────────────────────

export const getJsonReportUrl  = taskId => `${API_BASE}/report/${taskId}/json`
export const getHtmlReportUrl  = taskId => `${API_BASE}/report/${taskId}/html`

// ── Health ──────────────────────────────────────────────────────────────────

export const getHealth = () => api.get('/health')

export default api
