export function SeverityBadge({ severity }: { severity?: string }) {
  const normalized = String(severity || "Low").toLowerCase();
  const className =
    normalized.includes("response")
      ? "severity-response"
      : normalized.includes("critical")
      ? "severity-critical"
      : normalized.includes("high")
        ? "severity-high"
        : normalized.includes("medium")
          ? "severity-medium"
          : "severity-low";
  return <span className={`severity-pill ${className}`}>{severity || "Low"}</span>;
}
