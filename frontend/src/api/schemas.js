import { z } from "zod";

export const OverviewSchema = z.object({
  total_flows: z.number(),
  attack_flows: z.number(),
  attack_rate: z.number(),
  sessions: z.array(
    z.object({
      capture_session: z.number(),
      flow_count: z.number(),
      attack_count: z.number(),
    })
  ),
  severity_breakdown: z
    .array(
      z.object({
        severity: z.number(),
        label: z.string(),
        flow_count: z.number(),
      })
    )
    .default([]),
});

export const TimelineSchema = z.array(
  z.object({
    capture_session: z.number(),
    hour_bucket: z.string(),
    total_flows: z.number(),
    attack_flows: z.number(),
    severity_critical: z.number().default(0),
    severity_high: z.number().default(0),
    severity_medium: z.number().default(0),
    severity_low: z.number().default(0),
    total_bytes: z.number().default(0),
  })
);

export const CategoryListSchema = z.array(
  z.object({
    attack_category: z.string(),
    flow_count: z.number(),
    severity: z.number(),
  })
);

const HostRiskSchema = z.object({
  ip: z.string(),
  attack_flows: z.number(),
  attack_types: z.number().default(0),
  counterparts: z.number().default(0),
  max_severity: z.number().default(0),
});

export const SourcesTargetsSummarySchema = z.object({
  top_sources: z.array(HostRiskSchema),
  top_targets: z.array(HostRiskSchema),
  top_services: z.array(
    z.object({
      service: z.string(),
      capture_session: z.number().nullable().optional(),
      total_flows: z.number(),
      attack_flows: z.number(),
      max_severity: z.number(),
    })
  ),
  matrix: z.array(
    z.object({
      source_ip: z.string(),
      destination_ip: z.string(),
      attack_flows: z.number(),
      max_severity: z.number(),
    })
  ),
});

export const InvestigationSchema = z.object({
  ip: z.string(),
  total: z.number(),
  attack_flows: z.number().default(0),
  total_sbytes: z.number().default(0),
  total_dbytes: z.number().default(0),
  top_ports: z.array(z.object({ port: z.number(), count: z.number() })).default([]),
  events: z.array(
    z.object({
      flow_id: z.number(),
      start_ts: z.string(),
      capture_session: z.number().nullable().optional(),
      source_ip: z.string(),
      destination_ip: z.string(),
      src_port: z.number().nullable().optional(),
      destination_port: z.number(),
      protocol: z.string(),
      service: z.string(),
      state: z.string().nullable().optional(),
      duration_s: z.number().nullable().optional(),
      sbytes: z.number().nullable().optional(),
      dbytes: z.number().nullable().optional(),
      label: z.number(),
      attack_category: z.string().nullable().optional(),
      severity: z.number().nullable().optional(),
    })
  ),
  limit: z.number(),
  offset: z.number(),
});

export const AlertPageSchema = z.object({
  items: z.array(
    z.object({
      flow_id: z.number(),
      model_key: z.number().nullable().optional(),
      model_name: z.string().nullable().optional(),
      scored_at: z.string(),
      attack_score: z.number().nullable().optional(),
      anomaly_score: z.number().nullable().optional(),
      is_alert: z.boolean().nullable().optional(),
      priority: z.number().nullable().optional(),
      start_ts: z.string(),
      capture_session: z.number().nullable().optional(),
      source_ip: z.string(),
      destination_ip: z.string(),
      attack_category: z.string().nullable().optional(),
      severity: z.number().nullable().optional(),
      true_label: z.number().nullable().optional(),
      true_attack_cat: z.string().nullable().optional(),
    })
  ),
  total: z.number(),
  limit: z.number(),
  offset: z.number(),
});

export const SocRulesSchema = z.array(
  z.object({
    rule: z.string(),
    title: z.string(),
    description: z.string(),
    alert_count: z.number(),
    sample_events: z.array(z.record(z.any())).default([]),
  })
);

export const ModelPerformanceSchema = z.object({
  metrics: z.array(
    z.object({
      model_key: z.number(),
      model_name: z.string().nullable().optional(),
      model_version: z.string().nullable().optional(),
      model_task: z.string().nullable().optional(),
      threshold: z.number().nullable().optional(),
      scored_count: z.number(),
      alert_count: z.number(),
      tp: z.number().default(0),
      fp: z.number().default(0),
      tn: z.number().default(0),
      fn: z.number().default(0),
      precision: z.number().default(0),
      recall: z.number().default(0),
      fpr: z.number().default(0),
      false_alerts_per_hour: z.number().default(0),
    })
  ),
  offline_evaluation: z.record(z.any()).nullable().optional(),
});

export const MitreTacticsSchema = z.array(
  z.object({
    capture_session: z.number(),
    tactic: z.string(),
    attack_cat: z.string(),
    severity: z.number(),
    attack_flows: z.number(),
    unique_attackers: z.number(),
    unique_victims: z.number(),
    total_bytes: z.number(),
  })
);

export const MultiStageListSchema = z.array(
  z.object({
    src_ip: z.string(),
    src_is_private: z.boolean(),
    attack_flows: z.number(),
    tactic_count: z.number(),
    category_count: z.number(),
    victim_count: z.number(),
    max_severity: z.number(),
    tactics: z.array(z.string()),
    categories: z.array(z.string()),
    first_seen: z.string(),
    last_seen: z.string(),
    risk_score: z.number(),
  })
);

export const NetworkPostureSchema = z.array(
  z.object({
    capture_session: z.number(),
    direction: z.string(),
    total_flows: z.number(),
    attack_flows: z.number(),
    critical_flows: z.number(),
    high_flows: z.number(),
    total_sbytes: z.number(),
    total_dbytes: z.number(),
  })
);

export const ProtocolProfileSchema = z.array(
  z.object({
    capture_session: z.number(),
    proto: z.string(),
    service: z.string(),
    is_attack: z.number(),
    flow_count: z.number(),
    avg_duration_s: z.number(),
    avg_sbytes: z.number(),
    avg_dbytes: z.number(),
    avg_packets: z.number(),
    avg_loss: z.number(),
    avg_byte_ratio: z.number(),
  })
);

export const PortEvasionSchema = z.array(
  z.object({
    capture_session: z.number(),
    service: z.string(),
    dst_port: z.number(),
    flow_count: z.number(),
    attack_flows: z.number(),
    attack_rate_pct: z.number(),
    max_severity: z.number(),
  })
);

export const IncidentPageSchema = z.object({
  items: z.array(
    z.object({
      capture_session: z.number(),
      window_5m: z.string(),
      src_ip: z.string(),
      dst_ip: z.string(),
      attack_cat: z.string(),
      tactic: z.string().nullable().optional(),
      severity: z.number(),
      flow_count: z.number(),
      distinct_ports: z.number(),
      total_bytes: z.number(),
      first_seen: z.string(),
      last_seen: z.string(),
      recommended_action: z.string(),
    })
  ),
  total: z.number(),
  limit: z.number(),
  offset: z.number(),
});

export const PeakHoursSchema = z.object({
  peak_hour_utc: z.number().nullable().optional(),
  peak_hour_flows: z.number().default(0),
  dominant_category: z.string().nullable().optional(),
  dominant_category_flows: z.number().default(0),
  items: z.array(
    z.object({
      capture_session: z.number(),
      hour_utc: z.number(),
      attack_cat: z.string(),
      severity: z.number(),
      attack_flows: z.number(),
      unique_attackers: z.number(),
      unique_victims: z.number(),
      total_bytes: z.number(),
    })
  ),
});

export const SystemAttackProfileSchema = z.object({
  dst_ip: z.string(),
  dst_is_private: z.boolean(),
  attack_flows: z.number(),
  unique_attackers: z.number(),
  attack_types: z.number(),
  max_severity: z.number(),
  total_bytes: z.number(),
  first_seen: z.string(),
  last_seen: z.string(),
  peak_hour_utc: z.number(),
  peak_hour_flows: z.number(),
  dominant_attack_cat: z.string(),
  dominant_cat_flows: z.number(),
  dominant_service: z.string(),
});

export const SystemListSchema = z.array(SystemAttackProfileSchema);

export const SystemTimelineSchema = z.object({
  ip: z.string(),
  profile: SystemAttackProfileSchema.nullable().optional(),
  timeline: z.array(
    z.object({
      capture_session: z.number(),
      hour_bucket: z.string(),
      hour_utc: z.number(),
      attack_cat: z.string(),
      severity: z.number(),
      attack_flows: z.number(),
      unique_attackers: z.number(),
      total_bytes: z.number(),
    })
  ),
});

export const PlaybookTierSchema = z.object({
  severity: z.number(),
  label: z.string(),
  categories: z.array(z.string()),
  summary_action: z.string(),
  steps: z.array(z.string()),
});

export const PlaybookListSchema = z.array(PlaybookTierSchema);

export const ResponseIncidentSchema = z.object({
  incident_key: z.string(),
  capture_session: z.number(),
  window_5m: z.string(),
  src_ip: z.string(),
  dst_ip: z.string(),
  attack_cat: z.string(),
  tactic: z.string().nullable().optional(),
  severity: z.number(),
  flow_count: z.number(),
  distinct_ports: z.number(),
  total_bytes: z.number(),
  first_seen: z.string(),
  last_seen: z.string(),
  status: z.enum(["new", "investigating", "contained", "resolved", "false_positive"]),
  asset_weight: z.number(),
  assigned_to: z.string().nullable().optional(),
  notes: z.string().nullable().optional(),
  updated_at: z.string().nullable().optional(),
  confidence: z.number(),
  priority_score: z.number(),
  recommended_action: z.string(),
});

export const ResponseIncidentPageSchema = z.object({
  items: z.array(ResponseIncidentSchema),
  total: z.number(),
  status_counts: z.record(z.number()),
  limit: z.number(),
  offset: z.number(),
});

export const OlapRollupSchema = z.array(
  z.object({
    rollup_level: z.string(),
    capture_session: z.number().nullable().optional(),
    full_date: z.string().nullable().optional(),
    hour_utc: z.number().nullable().optional(),
    total_flows: z.number(),
    attack_flows: z.number(),
    attack_rate_pct: z.number(),
    total_bytes: z.number(),
  })
);

export const OlapDrilldownSchema = z.object({
  level: z.string(),
  next_level: z.string().nullable().optional(),
  filters_applied: z.record(z.string()),
  items: z.array(
    z.object({
      level: z.string(),
      key: z.string(),
      label: z.string(),
      total_flows: z.number(),
      attack_flows: z.number(),
      attack_rate_pct: z.number(),
      share_pct: z.number(),
      total_bytes: z.number(),
    })
  ),
});

export const OlapSliceSchema = z.object({
  dimension: z.string(),
  value: z.string(),
  breakdown_by: z.string(),
  total_flows: z.number(),
  total_attacks: z.number(),
  items: z.array(
    z.object({
      breakdown_key: z.string(),
      flow_count: z.number(),
      attack_flows: z.number(),
      attack_rate_pct: z.number(),
      total_bytes: z.number(),
    })
  ),
});

export const OlapDiceSchema = z.object({
  total_flows: z.number(),
  total_attacks: z.number(),
  attack_rate_pct: z.number(),
  items: z.array(
    z.object({
      capture_session: z.number(),
      proto: z.string(),
      service: z.string(),
      attack_cat: z.string(),
      severity: z.number(),
      flow_count: z.number(),
      attack_flows: z.number(),
      total_bytes: z.number(),
    })
  ),
});

export const OlapAnalyticsSchema = z.object({
  top_categories_by_session: z.array(z.record(z.any())),
  hourly_growth: z.array(z.record(z.any())),
  pareto_attackers: z.array(z.record(z.any())),
  host_quartiles: z.array(z.record(z.any())),
  service_vs_global: z.array(z.record(z.any())),
});
