import { ReactNode } from "react";
import { EmptyState } from "@/components/widgets/EmptyState";

export type Column<T> = {
  key: string;
  label: string;
  width?: string;
  render: (row: T, index: number) => ReactNode;
};

export function DataTable<T>({ rows, columns, emptyLabel }: { rows: T[]; columns: Column<T>[]; emptyLabel: string }) {
  if (!rows.length) return <EmptyState label={emptyLabel} />;
  return (
    <div className="table-shell">
      <table className="data-grid">
        <thead>
          <tr>
            {columns.map((column) => (
              <th key={column.key} style={{ width: column.width }}>
                {column.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr key={index}>
              {columns.map((column) => (
                <td key={column.key}>{column.render(row, index)}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
