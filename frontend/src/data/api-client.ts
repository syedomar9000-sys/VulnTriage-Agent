export const sessionExpiredEvent = 'vulntriage:session-expired'

export class ApiError extends Error {
  readonly status: number
  readonly retryAfterSeconds?: number
  readonly savedChunks?: number

  constructor(message: string, status: number, retryAfterSeconds?: number, savedChunks?: number) {
    super(message)
    this.status = status
    this.retryAfterSeconds = retryAfterSeconds
    this.savedChunks = savedChunks
  }
}

export async function apiRequest<T>(url: string, options?: RequestInit): Promise<T> {
  const response = await fetch(url, options).catch((error: unknown) => {
    if (options?.signal?.aborted) throw error
    throw new Error('Could not reach the dashboard server. Check that it is running and try again.')
  })
  const body = await response.json().catch(() => null)
  if (!response.ok) {
    if (response.status === 401 && !url.startsWith('/api/auth/')) {
      window.dispatchEvent(new Event(sessionExpiredEvent))
    }
    const retryHeader = response.headers.get('Retry-After')
    const retryAfterSeconds = response.status === 429 && retryHeader && /^\d{1,7}$/.test(retryHeader)
      ? Math.min(Number(retryHeader), 2_147_000) : undefined
    const savedHeader = response.headers.get('X-Scan-Saved-Chunks')
    const savedChunks = savedHeader && /^\d{1,7}$/.test(savedHeader) ? Number(savedHeader) : undefined
    throw new ApiError(typeof body?.detail === 'string' ? body.detail : 'The request failed. Try again.', response.status, retryAfterSeconds, savedChunks)
  }
  if (!body) throw new Error('The dashboard API returned an unexpected response.')
  return body
}

export function post<T>(url: string, body: object = {}): Promise<T> {
  return apiRequest(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
}
