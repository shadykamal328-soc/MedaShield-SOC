import { ReactNode } from "react";

export function PageHeader({
  kicker,
  title,
  copy,
  action
}: {
  kicker: string;
  title: string;
  copy: string;
  action?: ReactNode;
}) {
  return (
    <div className="page-header">
      <div>
        <div className="page-kicker">{kicker}</div>
        <h2 className="page-title">{title}</h2>
        <p className="page-copy">{copy}</p>
      </div>
      {action}
    </div>
  );
}
