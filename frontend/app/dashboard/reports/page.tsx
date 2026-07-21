"use client";

import { useQuery } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import { DataTable } from "@/components/tables/DataTable";
import { PageHeader } from "@/components/widgets/PageHeader";
import { useQueryFilterParam } from "@/hooks/useQueryFilterParam";
import { displayTime } from "@/lib/format";

const PAGE_SIZE = 100;

export default function ReportsPage() {
  const urlQuery = useQueryFilterParam();
  const reports = useQuery({ queryKey: ["reports"], queryFn: api.reports, refetchInterval: 10000 });
  const [page, setPage] = useState(0);
  const [query, setQuery] = useState("");
  const rows = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return (reports.data || []).filter((row) => !needle || JSON.stringify(row).toLowerCase().includes(needle));
  }, [query, reports.data]);
  const totalPages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
  const visibleRows = useMemo(() => rows.slice(page * PAGE_SIZE, page * PAGE_SIZE + PAGE_SIZE), [page, rows]);

  useEffect(() => {
    setQuery(urlQuery);
    setPage(0);
  }, [urlQuery]);

  useEffect(() => {
    setPage(0);
  }, [query]);

  function previousPage() {
    setPage((current) => Math.max(0, current - 1));
  }

  function nextPage() {
    setPage((current) => Math.min(totalPages - 1, current + 1));
  }

  return (
    <div data-testid="reports-ready">
      <PageHeader kicker="Evidence" title="Reports" copy={`${rows.length} of ${reports.data?.length || 0} generated PDF reports are visible.`} />
      <section className="panel">
        <div className="toolbar">
          <input className="field" placeholder="Search reports" value={query} onChange={(event) => setQuery(event.target.value)} />
          <button className="command-button" onClick={previousPage} disabled={page === 0}>
            Previous
          </button>
          <span className="page-copy">
            Page {page + 1} of {totalPages}
          </span>
          <button className="command-button" onClick={nextPage} disabled={page >= totalPages - 1}>
            Next
          </button>
        </div>
        <DataTable
          rows={visibleRows}
          emptyLabel={reports.isLoading ? "Loading report index..." : "No report files are available."}
          columns={[
            { key: "time", label: "Created", render: (row) => displayTime(row.created_at), width: "170px" },
            { key: "file", label: "Filename", render: (row) => String(row.filename || row.title || "report.pdf") },
            { key: "ip", label: "Source IP", render: (row) => String(row.source_ip || "Unknown") },
            { key: "status", label: "Status", render: (row) => String(row.status || "Ready") },
            {
              key: "download",
              label: "Download",
              render: (row) => {
                const filename = String(row.filename || "");
                return filename ? (
                  <a className="command-button" href={`/api/backend/mobile/reports/download/${encodeURIComponent(filename)}`}>
                    <Download size={15} />
                    PDF
                  </a>
                ) : (
                  "Unavailable"
                );
              }
            }
          ]}
        />
      </section>
    </div>
  );
}
