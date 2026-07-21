"use client";

import { KeyRound, ShieldCheck, ShieldX } from "lucide-react";
import { DataTable } from "@/components/tables/DataTable";
import { MetricCard } from "@/components/widgets/MetricCard";
import { PageHeader } from "@/components/widgets/PageHeader";
import { displayTime, sourceIp } from "@/lib/format";
import { useLiveStore } from "@/store/liveStore";

export default function AuthEventsPage() {
  const userLogins = useLiveStore((state) => state.userLogins);
  const loginFailures = useLiveStore((state) => state.loginFailures);
  const total = userLogins.length + loginFailures.length;
  const successRate = total ? `${((userLogins.length / total) * 100).toFixed(1)}%` : "0%";

  return (
    <div data-testid="auth-ready">
      <PageHeader kicker="Access" title="Authentication Events" copy="User login and failed login telemetry from FastAPI history endpoints." />
      <div className="grid three">
        <MetricCard label="Successful logins" value={String(userLogins.length)} note="Recent accepted sessions" icon={<ShieldCheck size={22} />} tone="green" />
        <MetricCard label="Login failures" value={String(loginFailures.length)} note="Failed attempts and brute force hints" icon={<ShieldX size={22} />} tone="red" />
        <MetricCard label="Success rate" value={successRate} note="Within retained history window" icon={<KeyRound size={22} />} tone="blue" />
      </div>
      <div className="grid two" style={{ marginTop: 14 }}>
        <section className="panel">
          <h3 className="panel-title">User logins</h3>
          <DataTable
            rows={userLogins.slice(0, 80)}
            emptyLabel="No successful login events available."
            columns={[
              { key: "time", label: "Time", render: (row) => displayTime(row), width: "170px" },
              { key: "user", label: "User", render: (row) => String(row.username || row.user || "Unknown") },
              { key: "ip", label: "IP", render: (row) => sourceIp(row) },
              { key: "status", label: "Status", render: (row) => String(row.status || "Success") }
            ]}
          />
        </section>
        <section className="panel">
          <h3 className="panel-title">Login failures</h3>
          <DataTable
            rows={loginFailures.slice(0, 80)}
            emptyLabel="No failed login events available."
            columns={[
              { key: "time", label: "Time", render: (row) => displayTime(row), width: "170px" },
              { key: "user", label: "User", render: (row) => String(row.username || row.user || "Unknown") },
              { key: "ip", label: "IP", render: (row) => sourceIp(row) },
              { key: "reason", label: "Reason", render: (row) => String(row.reason || row.status || "Failure") }
            ]}
          />
        </section>
      </div>
    </div>
  );
}
