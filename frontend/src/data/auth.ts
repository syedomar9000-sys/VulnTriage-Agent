import { apiRequest, post } from './api-client'

export interface User {
  id: number
  name: string
  email: string
}

interface Credentials {
  email: string
  password: string
}

export async function getSession(signal: AbortSignal): Promise<User | null> {
  const { user } = await apiRequest<{ user: User | null }>('/api/auth/me', { cache: 'no-store', signal })
  return user
}

export async function signIn(credentials: Credentials): Promise<User> {
  const { user } = await post<{ user: User }>('/api/auth/login', credentials)
  return user
}

export async function signUp(registration: Credentials & { name: string }): Promise<User> {
  const { user } = await post<{ user: User }>('/api/auth/signup', registration)
  return user
}

export async function signOut(): Promise<void> {
  await post('/api/auth/logout')
}
