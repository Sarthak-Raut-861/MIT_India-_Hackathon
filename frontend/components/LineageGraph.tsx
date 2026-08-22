"use client";

import { useMemo } from "react";
import {
  Background,
  MarkerType,
  ReactFlow,
  type Edge,
  type Node,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useSentinel } from "@/lib/store";

type KindData = { label: string; kind: string; hot: boolean; heat: number };

function KindNode({ data }: { data: KindData }) {
  const d = data;
  const palette: Record<string, string> = {
    source: "#4cc9f0",
    shield: "#00f5d4",
    service: "#e7eef8",
    store: "#e4c16f",
    external: "#ff2d55",
  };
  const color = d.hot ? "#ff2d55" : palette[d.kind] || "#e7eef8";
  return (
    <div
      className="min-w-[108px] border bg-black/70 px-2 py-1.5 text-center"
      style={{
        borderColor: color,
        boxShadow: d.hot ? "0 0 18px #ff2d5566" : `0 0 10px ${color}22`,
      }}
    >
      <div className="kicker" style={{ color }}>
        {d.kind}
      </div>
      <div className="text-[11px] font-medium tracking-wide" style={{ color }}>
        {d.label}
      </div>
    </div>
  );
}

const nodeTypes = { kind: KindNode };

export function LineageGraph() {
  const { lineage } = useSentinel();

  const { nodes, edges } = useMemo(() => {
    const ns: Node[] = (lineage?.nodes || []).map((n) => ({
      id: n.id,
      type: "kind",
      position: { x: n.x, y: n.y },
      data: { label: n.label, kind: n.kind, hot: n.hot, heat: n.heat },
      draggable: false,
      selectable: false,
    }));
    const es: Edge[] = (lineage?.edges || []).map((e) => ({
      id: e.id,
      source: e.source,
      target: e.target,
      animated: e.hot,
      style: {
        stroke: e.hot ? "#ff2d55" : "rgba(0,245,212,0.35)",
        strokeWidth: e.hot ? 2 : 1,
      },
      markerEnd: {
        type: MarkerType.ArrowClosed,
        color: e.hot ? "#ff2d55" : "#00f5d4",
        width: 14,
        height: 14,
      },
    }));
    return { nodes: ns, edges: es };
  }, [lineage]);

  return (
    <div className="h-full min-h-[280px] w-full">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        panOnDrag
        zoomOnScroll={false}
        proOptions={{ hideAttribution: true }}
        minZoom={0.5}
        maxZoom={1.4}
        colorMode="dark"
      >
        <Background color="rgba(0,245,212,0.08)" gap={22} />
      </ReactFlow>
    </div>
  );
}
