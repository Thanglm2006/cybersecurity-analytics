INSERT INTO dw.dim_attack_category (attack_key, attack_cat, tactic, severity) VALUES
 (1, 'Reconnaissance', 'Reconnaissance', 1),
 (2, 'Analysis', 'Reconnaissance', 1),
 (3, 'Fuzzers', 'Reconnaissance / Initial Access', 2),
 (4, 'Generic', 'Credential Access', 2),
 (5, 'DoS', 'Impact', 3),
 (6, 'Exploits', 'Initial Access / Execution', 3),
 (7, 'Shellcode', 'Execution', 4),
 (8, 'Backdoors', 'Persistence', 4),
 (9, 'Worms', 'Lateral Movement', 4),
 (99, 'Unknown', NULL, 2)
ON CONFLICT (attack_key) DO UPDATE SET attack_cat = EXCLUDED.attack_cat,
  tactic = EXCLUDED.tactic, severity = EXCLUDED.severity;
