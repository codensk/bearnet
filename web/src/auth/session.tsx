import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { ApiError, apiClient } from '../api/client';
import type { LoginRequest, SessionInfo } from '../api/types';
import { useRouter } from '../router';
import { subscribeToSessionExpiry } from './session-events';

export type SessionState =
  | { status: 'loading'; controlReachable: boolean }
  | { status: 'pending_bootstrap'; username: string; controlReachable: true }
  | { status: 'unauthenticated'; controlReachable: boolean; initialError?: string }
  | { status: 'authenticated'; info: SessionInfo; controlReachable: true };

interface SessionValue {
  state: SessionState;
  restartRequired: boolean;
  markRestartRequired: () => void;
  authenticate: (request: LoginRequest) => Promise<SessionInfo>;
  setAuthenticated: (info: SessionInfo) => void;
  setBootstrapPending: (username: string) => void;
  clearBootstrap: () => void;
  logout: () => Promise<void>;
}

const SessionContext = createContext<SessionValue | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<SessionState>({ status: 'loading', controlReachable: false });
  const [restartRequired, setRestartRequired] = useState(false);
  const stateRef = useRef(state);
  stateRef.current = state;
  const { navigate } = useRouter();

  useEffect(() => subscribeToSessionExpiry(() => {
    if (stateRef.current.status !== 'authenticated') return;
    setState({ status: 'unauthenticated', controlReachable: true });
  }), []);

  useEffect(() => {
    let active = true;
    apiClient<SessionInfo>('/api/v1/auth/session', { method: 'GET' })
      .then((info) => {
        if (active) setState({ status: 'authenticated', info, controlReachable: true });
      })
      .catch((error: unknown) => {
        if (!active) return;
        if (error instanceof ApiError && error.status === 401) {
          setState({ status: 'unauthenticated', controlReachable: true });
        } else {
          setState({
            status: 'unauthenticated',
            controlReachable: false,
            initialError: 'Служба управления недоступна. Проверьте HTTPS-соединение и повторите попытку.',
          });
        }
      });
    return () => {
      active = false;
    };
  }, []);

  const authenticate = useCallback(async (request: LoginRequest) => {
    return apiClient<SessionInfo>('/api/v1/auth/login', { method: 'POST', body: request });
  }, []);

  const setAuthenticated = useCallback((info: SessionInfo) => {
    setRestartRequired(false);
    setState({ status: 'authenticated', info, controlReachable: true });
  }, []);

  const markRestartRequired = useCallback(() => setRestartRequired(true), []);

  const setBootstrapPending = useCallback((username: string) => {
    setState({ status: 'pending_bootstrap', username, controlReachable: true });
  }, []);

  const clearBootstrap = useCallback(() => {
    setState({ status: 'unauthenticated', controlReachable: true });
  }, []);

  const logout = useCallback(async () => {
    if (state.status !== 'authenticated') return;
    try {
      await apiClient<void>('/api/v1/auth/logout', {
        method: 'POST',
        body: {},
        csrf: state.info.csrf_token,
      });
    } catch (error) {
      if (!(error instanceof ApiError && error.status === 401)) throw error;
    }
    setState({ status: 'unauthenticated', controlReachable: true });
    navigate('/login', { replace: true });
  }, [navigate, state]);

  const value = useMemo(
    () => ({ state, restartRequired, markRestartRequired, authenticate, setAuthenticated, setBootstrapPending, clearBootstrap, logout }),
    [state, restartRequired, markRestartRequired, authenticate, setAuthenticated, setBootstrapPending, clearBootstrap, logout],
  );
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionValue {
  const session = useContext(SessionContext);
  if (!session) throw new Error('useSession must be used inside SessionProvider');
  return session;
}
