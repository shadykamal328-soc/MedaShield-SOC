"use client";

import { QueryClient, QueryClientProvider, useQueries } from "@tanstack/react-query";
import { ReactNode, useEffect, useState } from "react";
import { api } from "@/lib/api";
import { useSentraWebSocket } from "@/hooks/useSentraWebSocket";
import { useLiveStore } from "@/store/liveStore";

function LiveBootstrapper() {
  useSentraWebSocket();
  const hydrate = useLiveStore((state) => state.hydrate);

  const results = useQueries({
    queries: [
      { queryKey: ["stats"], queryFn: api.stats, refetchInterval: 1000 },
      { queryKey: ["alerts"], queryFn: () => api.alerts(500), refetchInterval: 3500 },
      { queryKey: ["logs"], queryFn: () => api.logs(250), refetchInterval: 5000 },
      { queryKey: ["splunk-alerts"], queryFn: () => api.splunkAlerts(160), refetchInterval: 4000 },
      { queryKey: ["blocked-alerts"], queryFn: () => api.blockedAlerts(160), refetchInterval: 6000 },
      { queryKey: ["user-logins"], queryFn: () => api.userLogins(160), refetchInterval: 6000 },
      { queryKey: ["login-failures"], queryFn: () => api.loginFailures(160), refetchInterval: 6000 }
    ]
  });

  useEffect(() => {
    hydrate({
      stats: results[0].data,
      alerts: results[1].data,
      logs: results[2].data,
      splunkAlerts: results[3].data,
      blockedAlerts: results[4].data,
      userLogins: results[5].data,
      loginFailures: results[6].data
    });
  }, [
    hydrate,
    results[0].data,
    results[1].data,
    results[2].data,
    results[3].data,
    results[4].data,
    results[5].data,
    results[6].data
  ]);

  return null;
}

export function AppProviders({ children }: { children: ReactNode }) {
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            staleTime: 1500,
            retry: 1,
            refetchOnWindowFocus: false
          }
        }
      })
  );

  return (
    <QueryClientProvider client={queryClient}>
      <LiveBootstrapper />
      {children}
    </QueryClientProvider>
  );
}
