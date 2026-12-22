import React from "react";
import { AlertTriangle, Inbox, RefreshCw } from "lucide-react";

export function LoadingCard({ lines = 4 }) {
  return (
    <div className="state-box" style={{ alignItems: "stretch" }}>
      {Array.from({ length: lines }).map((_, idx) => (
        <div key={idx} className="skeleton" style={{ opacity: 1 - idx * 0.14 }} />
      ))}
    </div>
  );
}

export function ErrorState({ error, onRetry }) {
  const message =
    error?.response?.data?.message || error?.message || "Không thể kết nối tới FastAPI backend.";
  return (
    <div className="state-box">
      <AlertTriangle size={24} color="#f43f5e" />
      <div style={{ fontWeight: 600, color: "#e6eefc" }}>Lỗi tải dữ liệu</div>
      <div style={{ maxWidth: 480, fontSize: 12 }}>{message}</div>
      {onRetry && (
        <button type="button" className="btn btn-primary" onClick={onRetry}>
          <RefreshCw size={14} /> Thử lại
        </button>
      )}
    </div>
  );
}

export function EmptyState({ title = "Chưa có dữ liệu", description = "Thử thay đổi bộ lọc hoặc chạy ETL / ML scoring." }) {
  return (
    <div className="state-box">
      <Inbox size={24} color="#6c82a6" />
      <div style={{ fontWeight: 600, color: "#e6eefc" }}>{title}</div>
      <div style={{ maxWidth: 460, fontSize: 12 }}>{description}</div>
    </div>
  );
}
