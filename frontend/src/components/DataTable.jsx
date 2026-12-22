import React, { useState } from "react";
import {
  flexRender,
  getCoreRowModel,
  getSortedRowModel,
  useReactTable,
} from "@tanstack/react-table";
import { ArrowUpDown, ChevronLeft, ChevronRight } from "lucide-react";

export function DataTable({
  data,
  columns,
  total,
  limit = 50,
  offset = 0,
  onPageChange,
  emptyMessage = "Không có bản ghi phù hợp.",
}) {
  const [sorting, setSorting] = useState([]);
  const table = useReactTable({
    data,
    columns,
    state: { sorting },
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  });

  const canPrev = offset > 0;
  const canNext = typeof total === "number" ? offset + limit < total : data.length === limit;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            {table.getHeaderGroups().map((hg) => (
              <tr key={hg.id}>
                {hg.headers.map((header) => (
                  <th
                    key={header.id}
                    onClick={header.column.getCanSort() ? header.column.getToggleSortingHandler() : undefined}
                    style={{ cursor: header.column.getCanSort() ? "pointer" : "default" }}
                  >
                    <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                      {flexRender(header.column.columnDef.header, header.getContext())}
                      {header.column.getCanSort() && <ArrowUpDown size={11} opacity={0.55} />}
                    </span>
                  </th>
                ))}
              </tr>
            ))}
          </thead>
          <tbody>
            {table.getRowModel().rows.length === 0 ? (
              <tr>
                <td colSpan={columns.length} style={{ textAlign: "center", padding: 24, color: "var(--text-muted)" }}>
                  {emptyMessage}
                </td>
              </tr>
            ) : (
              table.getRowModel().rows.map((row) => (
                <tr key={row.id}>
                  {row.getVisibleCells().map((cell) => (
                    <td key={cell.id}>{flexRender(cell.column.columnDef.cell, cell.getContext())}</td>
                  ))}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      {onPageChange && (
        <div className="pagination">
          <span className="mono">
            {total !== undefined
              ? `${total === 0 ? 0 : offset + 1}–${Math.min(offset + data.length, total)} / ${total.toLocaleString("en-US")}`
              : `${data.length} dòng`}
          </span>
          <div style={{ display: "flex", gap: 6 }}>
            <button type="button" className="btn" disabled={!canPrev} onClick={() => onPageChange(Math.max(0, offset - limit))}>
              <ChevronLeft size={14} /> Trước
            </button>
            <button type="button" className="btn" disabled={!canNext} onClick={() => onPageChange(offset + limit)}>
              Sau <ChevronRight size={14} />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
