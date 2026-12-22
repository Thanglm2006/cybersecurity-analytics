import { useCallback, useMemo } from "react";
import { useSearchParams } from "react-router-dom";

const FILTER_KEYS = [
  "capture_session",
  "start_ts",
  "end_ts",
  "src_ip",
  "dst_ip",
  "attack_category",
  "severity",
];

export function useFilters() {
  const [searchParams, setSearchParams] = useSearchParams();

  const filters = useMemo(() => {
    const out = {};
    for (const key of FILTER_KEYS) {
      const value = searchParams.get(key);
      if (value) out[key] = value;
    }
    return out;
  }, [searchParams]);

  const setFilter = useCallback(
    (key, value) => {
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          if (value === undefined || value === null || value === "") {
            next.delete(key);
          } else {
            next.set(key, String(value));
          }
          return next;
        },
        { replace: true }
      );
    },
    [setSearchParams]
  );

  const resetFilters = useCallback(() => {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        for (const key of FILTER_KEYS) next.delete(key);
        return next;
      },
      { replace: true }
    );
  }, [setSearchParams]);

  const searchString = useMemo(() => {
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(filters)) {
      params.set(k, v);
    }
    const str = params.toString();
    return str ? `?${str}` : "";
  }, [filters]);

  return { filters, setFilter, resetFilters, searchString };
}
