"use client";

import { useQuery } from "@tanstack/react-query";
import { KeyRound, ShieldCheck, UserCog } from "lucide-react";
import { DataTable } from "@/components/tables/DataTable";
import { MetricCard } from "@/components/widgets/MetricCard";
import { PageHeader } from "@/components/widgets/PageHeader";

type MePayload = {
  user: {
    username: string;
    role: string;
    displayName: string;
  } | null;
};

const roleScope: Record<string, string[]> = {
  admin: ["Overview", "Network", "Devices", "Alerts", "Analytics", "Data", "Blocked", "Reports", "Auth Events", "Splunk", "Health", "Settings", "Profile"],
  analyst: ["Overview", "Network", "Devices", "Alerts", "Analytics", "Reports"],
  viewer: ["Overview", "Analytics"]
};

export default function ProfilePage() {
  const me = useQuery({
    queryKey: ["me"],
    queryFn: async () => {
      const response = await fetch("/api/auth/me", { cache: "no-store" });
      if (!response.ok) throw new Error("Unable to load current user");
      return (await response.json()) as MePayload;
    }
  });
  const user = me.data?.user;
  const scope = roleScope[user?.role || "viewer"] || [];

  return (
    <div data-testid="profile-ready">
      <PageHeader kicker="Account" title="Administrator Profile" copy="Current authenticated session and role-based access scope." />
      <div className="grid three">
        <MetricCard label="Display name" value={user?.displayName || "Unknown"} note={user?.username || "No user loaded"} icon={<UserCog size={22} />} tone="blue" />
        <MetricCard label="Role" value={user?.role || "Unknown"} note="Middleware enforced" icon={<ShieldCheck size={22} />} tone="green" />
        <MetricCard label="Session" value={user ? "Active" : "Missing"} note="httpOnly signed cookie" icon={<KeyRound size={22} />} />
      </div>
      <section className="panel" style={{ marginTop: 14 }}>
        <h3 className="panel-title">Access scope</h3>
        <DataTable
          rows={scope.map((moduleName) => ({ moduleName }))}
          emptyLabel={me.isLoading ? "Loading profile..." : "No modules are assigned to this role."}
          columns={[
            { key: "module", label: "Module", render: (row) => row.moduleName },
            { key: "access", label: "Access", render: () => "Allowed" }
          ]}
        />
      </section>
    </div>
  );
}
