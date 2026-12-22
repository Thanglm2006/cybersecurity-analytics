import React, { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { format, parseISO } from "date-fns";
import { Search } from "lucide-react";
import { fetchInvestigation } from "../api/soc.js";
import { EChartBox } from "../charts/EChartBox.jsx";
import { DataTable } from "../components/DataTable.jsx";
import { SeverityBadge, formatBytes, formatNumber } from "../components/SeverityBadge.jsx";
import { EmptyState, ErrorState, LoadingCard } from "../components/StateView.jsx";

export function InvestigationPage({ filters }) {
  const [searchParams, setSearchParams] = useSearchParams();
  const activeIp = searchParams.get("ip") || "";
  const [draftIp, setDraftIp] = useState(activeIp);
  const [offset, setOffset] = useState(0);
  const limit = 50;

  const query = useQuery({
    queryKey: ["investigation", activeIp, filters, offset],
    queryFn: () => fetchInvestigation(activeIp, filters, { limit, offset }),
    enabled: Boolean(activeIp),
  });

  const handleSubmit = (e) => {
    e.preventDefault();
    const cleaned = draftIp.trim();
    if (!cleaned) return;
    setOffset(0);
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.set("ip", cleaned);
        return next;
      },
      { replace: true }
    );
  };

  const portOption = useMemo(() => {
    const ports = query.data?.top_ports || [];
    return {
      backgroundColor: "transparent",
      tooltip: { trigger: "axis" },
      grid: { left: 60, right: 16, top: 14, bottom: 26 },
      xAxis: {
        type: "category",
        data: ports.map((p) => String(p.port)),
        axisLabel: { color: "#9fb2d1", fontSize: 11 },
      },
      yAxis: {
        type: "value",
        axisLabel: { color: "#6c82a6", fontSize: 11 },
        splitLine: { lineStyle: { color: "#1f2e4a", type: "dashed" } },
      },
      series: [
        {
          type: "bar",
          data: ports.map((p) => p.count),
          itemStyle: { color: "#38bdf8", borderRadius: [4, 4, 0, 0] },
        },
      ],
    };
  }, [query.data]);

  const columns = useMemo(
    () => [
      {
        accessorKey: "start_ts",
        header: "Thời gian (UTC)",
        cell: ({ getValue }) => {
          try {
            return <span className="mono">{format(parseISO(getValue()), "yyyy-MM-dd HH:mm:ss")}</span>;
          } catch {
            return <span className="mono">{getValue()}</span>;
          }
        },
      },
      {
        accessorKey: "capture_session",
        header: "Đợt",
        cell: ({ getValue }) => <span className="badge badge-info">S{getValue() ?? "?"}</span>,
      },
      {
        accessorKey: "source_ip",
        header: "Source IP",
        cell: ({ getValue }) => <span className="mono">{getValue()}</span>,
      },
      {
        accessorKey: "destination_ip",
        header: "Destination IP",
        cell: ({ getValue }) => <span className="mono">{getValue()}</span>,
      },
      {
        accessorKey: "destination_port",
        header: "Dst Port",
        cell: ({ getValue }) => <span className="mono">{getValue()}</span>,
      },
      { accessorKey: "protocol", header: "Proto" },
      { accessorKey: "service", header: "Service" },
      {
        accessorKey: "sbytes",
        header: "Bytes (S/D)",
        cell: ({ row }) => (
          <span className="mono">
            {formatBytes(row.original.sbytes)} / {formatBytes(row.original.dbytes)}
          </span>
        ),
      },
      {
        accessorKey: "attack_category",
        header: "Nhãn / Severity",
        cell: ({ row }) => (
          <span style={{ display: "inline-flex", gap: 6, alignItems: "center" }}>
            <SeverityBadge severity={row.original.severity} />
            <span style={{ color: "var(--text-secondary)", fontSize: 12 }}>
              {row.original.attack_category || (row.original.label === 1 ? "Attack" : "Normal")}
            </span>
          </span>
        ),
      },
    ],
    []
  );

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Điều tra IP</h1>
          <p className="page-desc">
            Chọn một địa chỉ IP nguồn hoặc đích để xem lưu lượng, cổng đích, giao thức, dịch vụ và chi tiết sự kiện theo dòng thời gian.
          </p>
        </div>
      </div>

      <div className="card">
        <form onSubmit={handleSubmit} style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
          <input
            className="control mono"
            style={{ minWidth: 280 }}
            placeholder="Nhập IP cần điều tra (vd: 175.45.176.1)"
            value={draftIp}
            onChange={(e) => setDraftIp(e.target.value)}
          />
          <button type="submit" className="btn btn-primary">
            <Search size={14} /> Điều tra
          </button>
        </form>
      </div>

      {!activeIp ? (
        <div className="card">
          <EmptyState
            title="Chưa chọn địa chỉ IP"
            description="Nhập IPv4/IPv6 ở ô phía trên hoặc bấm vào bất kỳ IP nào từ trang Nguồn & mục tiêu hoặc bảng Alert."
          />
        </div>
      ) : query.isError ? (
        <div className="card">
          <ErrorState error={query.error} onRetry={() => query.refetch()} />
        </div>
      ) : query.isLoading ? (
        <div className="card"><LoadingCard lines={6} /></div>
      ) : (
        <>
          <div className="kpi-grid">
            <div className="card">
              <div className="kpi-label">IP đang điều tra</div>
              <div className="kpi-value" style={{ fontSize: 20 }}>{query.data.ip}</div>
            </div>
            <div className="card">
              <div className="kpi-label">Tổng flow liên quan</div>
              <div className="kpi-value">{formatNumber(query.data.total)}</div>
            </div>
            <div className="card">
              <div className="kpi-label">Flow tấn công</div>
              <div className="kpi-value" style={{ color: "#fb7185" }}>{formatNumber(query.data.attack_flows)}</div>
            </div>
            <div className="card">
              <div className="kpi-label">Tổng byte (S / D)</div>
              <div className="kpi-value" style={{ fontSize: 18 }}>
                {formatBytes(query.data.total_sbytes)} / {formatBytes(query.data.total_dbytes)}
              </div>
            </div>
          </div>

          <div className="card">
            <div className="card-header">
              <h2 className="card-title">Top cổng đích</h2>
              <span className="card-sub">Theo bộ lọc hiện tại</span>
            </div>
            {(query.data.top_ports || []).length === 0 ? (
              <EmptyState title="Không có dữ liệu cổng đích" />
            ) : (
              <EChartBox option={portOption} height={220} />
            )}
          </div>

          <div className="card">
            <div className="card-header">
              <h2 className="card-title">Dòng sự kiện (flows)</h2>
              <span className="card-sub">Sắp xếp mới nhất trước</span>
            </div>
            <DataTable
              data={query.data.events}
              columns={columns}
              total={query.data.total}
              limit={limit}
              offset={offset}
              onPageChange={setOffset}
            />
          </div>
        </>
      )}
    </>
  );
}
