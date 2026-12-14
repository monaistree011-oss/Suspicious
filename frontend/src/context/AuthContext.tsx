import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { AppConfig, ParsedIndicator, Submission, User } from '../types';

const DEFAULT_CONFIG: AppConfig = {
  org_name: 'Meridian Group',
  report_address: 'suspicious@meridian.example',
  app_name: 'Suspicious',
  version: '2.4.0',
};
import {
  api,
  apiAddComment,
  apiCreateIndicatorSubmission,
  apiGetSession,
  apiListInvestigation,
  apiListSubmissions,
  apiLoginLocal,
  apiLoginSSO,
  apiLogout,
  apiRecheckSubmission,
  apiUpdateInvestigationCase,
  apiUpdateMe,
  apiUploadArtifactSubmission,
  fetchConfig,
} from '../api/client';

interface AuthContextValue {
  user: User | null;
  config: AppConfig;
  submissions: Submission[];
  investigationCases: Submission[];
  isAuthenticated: boolean;
  authLoading: boolean;
  refreshSubmissions: () => Promise<void>;
  refreshInvestigation: () => Promise<void>;
  loginWithSSO: () => Promise<void>;
  loginLocal: (username: string, password: string) => Promise<void>;
  logout: () => void;
  updateProfile: (updates: Partial<User>) => void;
  createIndicatorSubmission: (
    indicators: ParsedIndicator[],
    contextText: string
  ) => Promise<Submission>;
  createArtifactSubmission: (
    kind: 'MAIL' | 'FILE',
    nameOrSubject: string,
    contextText: string,
    fileObj?: File
  ) => Promise<Submission>;
  recheckSubmission: (submissionId: number) => Promise<Submission>;
  addComment: (submissionId: number, body: string, isInternal: boolean) => void;
  updateSubmissionMeta: (
    submissionId: number,
    updates: Partial<Pick<Submission, 'verdict' | 'status' | 'context'>>
  ) => void;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

const STORAGE_USER_KEY = 'suspicious_demo_user';

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<User | null>(null);
  const [authLoading, setAuthLoading] = useState(true);
  const [config, setConfig] = useState<AppConfig>(DEFAULT_CONFIG);
  const [submissions, setSubmissions] = useState<Submission[]>([]);
  const [investigationCases, setInvestigationCases] = useState<Submission[]>([]);

  useEffect(() => {
    fetchConfig()
      .then((c) => setConfig(c))
      .catch(() => {});
    apiGetSession()
      .then((me) => {
        if (me) {
          setUser(me);
          localStorage.setItem(STORAGE_USER_KEY, JSON.stringify(me));
        } else {
          setUser(null);
          localStorage.removeItem(STORAGE_USER_KEY);
        }
      })
      .catch(() => {
        setUser(null);
        localStorage.removeItem(STORAGE_USER_KEY);
      })
      .finally(() => setAuthLoading(false));
  }, []);

  useEffect(() => {
    const id = api.interceptors.response.use(undefined, (error) => {
      const path = error.config?.url || '';
      if (error.response?.status === 401 && !path.startsWith('/auth/')) {
        setUser(null);
        localStorage.removeItem(STORAGE_USER_KEY);
      }
      return Promise.reject(error);
    });
    return () => api.interceptors.response.eject(id);
  }, []);

  const refreshInvestigation = useCallback(async () => {
    try {
      const rows = await apiListInvestigation(50);
      setInvestigationCases(rows);
    } catch {
      // Keep the last successfully loaded data if the request fails.
    }
  }, []);

  const refreshSubmissions = useCallback(async () => {
    try {
      const rows = await apiListSubmissions(50);
      setSubmissions(rows);
      if (user?.is_cert) {
        void refreshInvestigation();
      }
    } catch {
      // Keep the last successfully loaded data if the request fails.
    }
  }, [user?.is_cert, refreshInvestigation]);

  useEffect(() => {
    if (user) {
      refreshSubmissions();
      if (user.is_cert) {
        refreshInvestigation();
      }
    }
  }, [user, refreshSubmissions, refreshInvestigation]);

  const loginWithSSO = useCallback(async () => {
    const logged = await apiLoginSSO();
    setUser(logged);
    localStorage.setItem(STORAGE_USER_KEY, JSON.stringify(logged));
  }, []);

  const loginLocal = useCallback(async (username: string, password: string) => {
    if (!username.trim() || !password.trim()) {
      throw new Error('Username and password are required');
    }
    try {
      const logged = await apiLoginLocal(username, password);
      setUser(logged);
      localStorage.setItem(STORAGE_USER_KEY, JSON.stringify(logged));
      return;
    } catch (err: unknown) {
      if (
        typeof err === 'object' &&
        err !== null &&
        'response' in err &&
        (err as { response?: { status?: number } }).response?.status === 401
      ) {
        throw new Error('Invalid username or password');
      }
      throw new Error('Could not sign in. Check that the backend is running and try again.');
    }
  }, []);

  const logout = useCallback(() => {
    apiLogout().catch(() => {});
    setUser(null);
    setSubmissions([]);
    setInvestigationCases([]);
    localStorage.removeItem(STORAGE_USER_KEY);
  }, []);

  const updateProfile = useCallback((updates: Partial<User>) => {
    apiUpdateMe({ name: updates.name, country: updates.country }).catch(() => {});
    setUser((prev) => {
      if (!prev) return prev;
      const next = { ...prev, ...updates };
      localStorage.setItem(STORAGE_USER_KEY, JSON.stringify(next));
      return next;
    });
  }, []);

  const createIndicatorSubmission = useCallback(
    async (indicators: ParsedIndicator[], contextText: string): Promise<Submission> => {
      const joined = indicators.map((i) => i.raw || i.refanged).join('\n');
      const created = await apiCreateIndicatorSubmission(joined, contextText);
      setSubmissions((prev) => [created, ...prev]);
      setInvestigationCases((prev) => [created, ...prev]);
      return created;
    },
    []
  );

  const createArtifactSubmission = useCallback(
    async (
      _kind: 'MAIL' | 'FILE',
      _nameOrSubject: string,
      contextText: string,
      fileObj?: File
    ): Promise<Submission> => {
      if (!fileObj) throw new Error('Please select a file to submit');
      const created = await apiUploadArtifactSubmission(fileObj, contextText);
      setSubmissions((prev) => [created, ...prev]);
      setInvestigationCases((prev) => [created, ...prev]);
      return created;
    },
    []
  );

  const recheckSubmission = useCallback(async (submissionId: number): Promise<Submission> => {
    const updated = await apiRecheckSubmission(submissionId);
    const applyUpdated = (list: Submission[]) =>
      list.map((sub) => (sub.id === submissionId ? updated : sub));
    setSubmissions(applyUpdated);
    setInvestigationCases(applyUpdated);
    return updated;
  }, []);
  const addComment = useCallback(
    (submissionId: number, body: string, isInternal: boolean) => {
      if (!body.trim() || !user) return;
      apiAddComment(submissionId, body, isInternal).catch(() => {});
      const applyComment = (list: Submission[]) =>
        list.map((sub) => {
          if (sub.id !== submissionId) return sub;
          const nextComments = [
            ...(sub.comments ?? []),
            {
              id: Date.now(),
              author_name: user.name,
              author_email: user.email,
              is_internal: isInternal,
              body: body.trim(),
              created_at: new Date().toISOString(),
            },
          ];
          return { ...sub, comments: nextComments };
        });
      setSubmissions(applyComment);
      setInvestigationCases(applyComment);
    },
    [user]
  );

  const updateSubmissionMeta = useCallback(
    (
      submissionId: number,
      updates: Partial<Pick<Submission, 'verdict' | 'status' | 'context'>>
    ) => {
      // Sanitize null → undefined so type stays clean
      const safeUpdates = { ...updates, context: updates.context ?? undefined };
      apiUpdateInvestigationCase(submissionId, safeUpdates).catch(() => {});
      const applyUpdate = (list: Submission[]) =>
        list.map((sub) => (sub.id === submissionId ? { ...sub, ...safeUpdates } : sub));
      setSubmissions(applyUpdate);
      setInvestigationCases(applyUpdate);
    },
    []
  );

  return (
    <AuthContext.Provider
      value={{
        user,
        config,
        submissions,
        investigationCases,
        isAuthenticated: Boolean(user),
        authLoading,
        refreshSubmissions,
        refreshInvestigation,
        loginWithSSO,
        loginLocal,
        logout,
        updateProfile,
        createIndicatorSubmission,
        createArtifactSubmission,
        recheckSubmission,
        addComment,
        updateSubmissionMeta,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}
