export const sessionExpiredEvent = 'vulntriage:session-expired'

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
    throw new Error(typeof body?.detail === 'string' ? body.detail : 'The request failed. Try again.')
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
