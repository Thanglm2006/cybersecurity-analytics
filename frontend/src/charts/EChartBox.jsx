import React, { useEffect, useRef } from "react";
import * as echarts from "echarts";

export function EChartBox({ option, height = 280, onChartClick }) {
  const containerRef = useRef(null);
  const instanceRef = useRef(null);
  const clickRef = useRef(onChartClick);
  clickRef.current = onChartClick;

  useEffect(() => {
    if (!containerRef.current) return;
    const chart = echarts.init(containerRef.current, undefined, { renderer: "canvas" });
    instanceRef.current = chart;

    chart.on("click", (params) => {
      if (clickRef.current) clickRef.current(params);
    });

    const ro = new ResizeObserver(() => chart.resize());
    ro.observe(containerRef.current);

    return () => {
      ro.disconnect();
      chart.dispose();
      instanceRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (instanceRef.current && option) {
      instanceRef.current.setOption(option, { notMerge: true });
    }
  }, [option]);

  return <div ref={containerRef} style={{ width: "100%", height }} />;
}
