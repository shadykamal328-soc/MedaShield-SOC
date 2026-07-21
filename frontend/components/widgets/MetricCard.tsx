import { ReactNode } from "react";

export function MetricCard({
  label,
  value,
  note,
  icon,
  tone = "cyan"
}: {
  label: string;
  value: string;
  note?: string;
  icon: ReactNode;
  tone?: "cyan" | "green" | "yellow" | "red" | "blue";
}) {
  const color = {
    cyan: "var(--cyan)",
    green: "var(--green)",
    yellow: "var(--yellow)",
    red: "var(--red)",
    blue: "var(--blue)"
  }[tone];

  return (
    <section className="metric-card">
      <div className="metric-top">
        <span className="metric-label">{label}</span>
        <span style={{ color }}>{icon}</span>
      </div>
      <div>
        <div className="metric-value">{value}</div>
        {note ? <div className="metric-note">{note}</div> : null}
      </div>
    </section>
  );
}
