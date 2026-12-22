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
