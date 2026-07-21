"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  BarChart3,
  Bell,
  Database,
  FileText,
  HeartPulse,
  Lock,
  Network,
  Radar,
  Router,
  Settings,
  ShieldCheck,
  UserCog,
  UserCheck
} from "lucide-react";

const items = [
  { href: "/dashboard/overview", label: "Overview", icon: Radar },
  { href: "/dashboard/network", label: "Network", icon: Network },
  { href: "/dashboard/network-devices", label: "Devices", icon: Router },
  { href: "/dashboard/alerts", label: "Alerts", icon: Bell },
  { href: "/dashboard/analytics", label: "Analytics", icon: BarChart3 },
  { href: "/dashboard/data", label: "Data", icon: Database },
  { href: "/dashboard/blocked", label: "Blocked", icon: Lock },
  { href: "/dashboard/reports", label: "Reports", icon: FileText },
  { href: "/dashboard/auth-events", label: "Auth Events", icon: UserCheck },
  { href: "/dashboard/splunk", label: "Splunk", icon: Activity },
  { href: "/dashboard/health", label: "Health", icon: HeartPulse },
  { href: "/dashboard/settings", label: "Settings", icon: Settings },
  { href: "/dashboard/profile", label: "Profile", icon: UserCog }
];

export function Sidebar() {
  const pathname = usePathname();

  return (
    <aside className="sidebar">
      <div className="brand">
        <div className="brand-mark">
          <ShieldCheck size={22} />
        </div>
        <div className="brand-copy">
          <div className="brand-title">SentraIQ SOC</div>
          <div className="brand-subtitle">Next clone</div>
        </div>
      </div>
      <nav className="nav-group" aria-label="SOC modules">
        {items.map((item) => {
          const Icon = item.icon;
          const active = pathname === item.href || pathname.startsWith(`${item.href}/`);
          return (
            <Link key={item.href} href={item.href} className={`nav-link${active ? " active" : ""}`}>
              <Icon size={18} />
              <span className="nav-text">{item.label}</span>
            </Link>
          );
        })}
      </nav>
    </aside>
  );
}
