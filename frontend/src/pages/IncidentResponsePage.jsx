import React, { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { fetchPlaybook } from "../api/soc.js";
import { FuzzyResponsePanel } from "../components/FuzzyResponsePanel.jsx";

export function IncidentResponsePage({ filters }) {
  const [assetWeight, setAssetWeight] = useState(1.0);

  const playbookQuery = useQuery({
    queryKey: ["response-playbook"],
    queryFn: fetchPlaybook,
    staleTime: Infinity,
  });

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Xử lý tấn công (Fuzzy Logic + Playbook)</h1>
          <p className="page-desc">
            Mô phỏng quyết định ứng cứu bằng hệ suy diễn mờ <strong>Mamdani Fuzzy Logic</strong> dựa trên kiểu tấn công, số lần tấn công và trọng số tài sản.
          </p>
        </div>
      </div>

      <FuzzyResponsePanel
        captureSession={filters?.capture_session}
        assetWeight={assetWeight}
        onAssetWeightChange={setAssetWeight}
      />

      <div className="card">
        <div className="card-header">
          <h2 className="card-title">Khung Playbook 4 mức xử lý</h2>
          <span className="card-sub">Tham chiếu quy trình ứng cứu theo mức nghiêm trọng</span>
        </div>
        <div className="grid-2">
          {(playbookQuery.data || []).map((tier) => (
            <div key={tier.severity} className="rule-card">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <strong>Mức {tier.severity} · {tier.label}</strong>
                <span className="card-sub">{tier.categories.join(", ")}</span>
              </div>
              <div style={{ fontSize: 12, color: "#fbbf24" }}>{tier.summary_action}</div>
              <ul style={{ margin: "4px 0 0", paddingLeft: 18, fontSize: 12, color: "var(--text-secondary)", display: "flex", flexDirection: "column", gap: 3 }}>
                {tier.steps.map((s) => <li key={s}>{s}</li>)}
              </ul>
            </div>
          ))}
        </div>
      </div>
    </>
  );
}
