import * as React from "react";
import { ArrowRight } from "lucide-react";
import { AgentIcon } from "@/components/AgentIcon";
import {
  activityRanges,
  activitySummary,
  axisLabels,
  buildAgentActivity,
  DEFAULT_ACTIVITY_RANGE,
  isActivityRange,
  peakLabel,
  rowsThatFit,
  sparklinePoints,
  trendLabel,
  type ActivityRange,
  type AgentActivityRow,
  type RangeSpec
} from "@/lib/agent-activity";
import { relativeTime } from "@/lib/format";
import type { ConsoleState } from "@/lib/types";
import { cn } from "@/lib/utils";

const RANGE_STORAGE_KEY = "sgw.dashboard.agents.range";

const SPARK_W = 220;
const SPARK_H = 40;

// mid-tone colors that read on both the dark and light card
const profileColors: Record<string, string> = {
  codex: "#6d7cff",
  claudecode: "#e07a5f",
  cursor: "#8b95a1",
  geminicli: "#4f8ff0",
  copilot: "#a371f7",
  opencode: "#d4a373",
  windsurf: "#14b8a6",
  hermes: "#e0a43a",
  openclaw: "#ef6f6c",
  zeptoclaw: "#3fb8e0",
  openhands: "#d9a93c",
  antigravity: "#5d9cec",
  omnigent: "#c678dd",
  vscode: "#3b8eea"
};
const fallbackColors = ["#21b8a6", "#f0a35e", "#b07cf0", "#e0b341", "#4fb3e8", "#e87a9f"];

function colorFor(row: Pick<AgentActivityRow, "key" | "profileId">): string {
  if (row.profileId && profileColors[row.profileId]) return profileColors[row.profileId];
  let hash = 0;
  for (let i = 0; i < row.key.length; i++) hash = (hash * 31 + row.key.charCodeAt(i)) >>> 0;
  return fallbackColors[hash % fallbackColors.length];
}

export function useAgentActivityRange(): [ActivityRange, (range: ActivityRange) => void] {
  const [range, setRange] = React.useState<ActivityRange>(() => {
    try {
      const saved = localStorage.getItem(RANGE_STORAGE_KEY);
      return isActivityRange(saved) ? saved : DEFAULT_ACTIVITY_RANGE;
    } catch {
      return DEFAULT_ACTIVITY_RANGE;
    }
  });
  const update = React.useCallback((next: ActivityRange) => {
    setRange(next);
    try {
      localStorage.setItem(RANGE_STORAGE_KEY, next);
    } catch {
      // private windows can refuse storage; the switch still works for this session
    }
  }, []);
  return [range, update];
}

export function AgentActivityRangeSwitch({ range, onChange }: { range: ActivityRange; onChange: (range: ActivityRange) => void }) {
  return (
    <div className="sgw-activity-range" role="group" aria-label="Agent activity range" data-agent-activity-range>
      {activityRanges.map((option) => (
        <button
          key={option}
          type="button"
          className={cn("sgw-activity-range-option", option === range && "is-on")}
          aria-pressed={option === range}
          data-range-option={option}
          onClick={() => onChange(option)}
        >
          {option}
        </button>
      ))}
    </div>
  );
}

export function AgentActivityPanel({
  state,
  range,
  onOpenAgents
}: {
  state: ConsoleState;
  range: ActivityRange;
  onOpenAgents: () => void;
}) {
  const report = React.useMemo(
    () => buildAgentActivity(state.requests, state.agents, range),
    [state.requests, state.agents, range]
  );
  const spec = report.spec;
  const [axisStart, axisMid, axisEnd] = axisLabels(report);
  const [expanded, setExpanded] = React.useState(false);
  const { listRef, fit } = useRowsThatFit(report.rows, expanded);
  const shown = expanded ? report.rows.length : Math.min(fit, report.rows.length);
  const hidden = report.rows.length - shown;

  return (
    <div
      className="sgw-agent-activity flex h-full min-h-0 flex-col"
      data-agent-activity
      data-range={range}
      data-active-rows={report.rows.length}
      data-active-now={report.activeNow}
      data-visible-rows={shown}
      data-hidden-rows={hidden}
      data-expanded={expanded ? "true" : "false"}
    >
      <p className="sgw-agent-activity-summary" data-agent-activity-summary>
        {activitySummary(report)}
      </p>

      {report.rows.length > 0 ? (
        <>
          <div className="sgw-agent-activity-grid sgw-agent-activity-axis" aria-hidden="true">
            <span />
            <span className="sgw-agent-activity-axis-labels">
              <span>{axisStart}</span>
              <span>{axisMid}</span>
              <span>{axisEnd}</span>
            </span>
            <span className="sgw-agent-activity-trend-col" />
            <span />
          </div>
          <div
            ref={listRef}
            className={cn("sgw-agent-activity-list min-h-0 flex-1", expanded && "is-expanded")}
            data-agent-activity-list
          >
            {report.rows.map((row, index) => (
              <ActivityRow key={row.key} row={row} spec={spec} clipped={index >= shown} />
            ))}
          </div>
          {hidden > 0 || expanded ? (
            <button
              type="button"
              className="sgw-agent-activity-more"
              aria-expanded={expanded}
              data-agent-activity-more
              onClick={() => setExpanded((value) => !value)}
            >
              {expanded ? "Show fewer" : `+${hidden} more`}
            </button>
          ) : null}
        </>
      ) : (
        <div className="sgw-agent-activity-empty flex-1" data-agent-activity-empty>
          <span>No agent has used s-gw in the last {spec.spanLabel}.</span>
          <span>Requests from connected agents show up here.</span>
        </div>
      )}

      <div className="sgw-agent-activity-foot" data-agent-activity-idle>
        {report.idle.length > 0 ? (
          <>
            <span>No activity in {spec.spanLabel}:</span>
            {report.idle.map((agent) => (
              <span key={agent.key} className="sgw-agent-activity-pill">{agent.name}</span>
            ))}
          </>
        ) : null}
        <button type="button" className="sgw-agent-activity-link" onClick={onOpenAgents}>
          Open Agents page <ArrowRight className="h-3.5 w-3.5" />
        </button>
      </div>
    </div>
  );
}

// The card has a fixed grid height. Count the rows that fit whole so the rest go
// behind a "+N more" button instead of being cut off mid-row with no hint.
function useRowsThatFit(rows: AgentActivityRow[], expanded: boolean) {
  const listRef = React.useRef<HTMLDivElement>(null);
  const [fit, setFit] = React.useState(rows.length);

  React.useLayoutEffect(() => {
    const list = listRef.current;
    if (!list || expanded) return;
    const measure = () => {
      const bottoms: number[] = [];
      list.querySelectorAll<HTMLElement>("[data-agent-activity-row]").forEach((row) => {
        bottoms.push(row.offsetTop + row.offsetHeight);
      });
      setFit(rowsThatFit(list.clientHeight, bottoms));
    };
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(list);
    return () => observer.disconnect();
  }, [rows, expanded]);

  return { listRef, fit };
}

function ActivityRow({ row, spec, clipped }: { row: AgentActivityRow; spec: RangeSpec; clipped: boolean }) {
  const color = colorFor(row);
  const trendKind = row.trend.kind === "change" ? (row.trend.percent > 0 ? "up" : "down") : row.trend.kind;
  return (
    <div
      className={cn("sgw-agent-activity-grid sgw-agent-activity-row", clipped && "is-clipped")}
      data-agent-activity-row={row.key}
      data-clipped={clipped ? "true" : "false"}
      aria-hidden={clipped || undefined}
    >
      <div className="flex min-w-0 items-center gap-2.5">
        <AgentIcon name={row.name} className="h-8 w-8" />
        <div className="min-w-0">
          <div className="sgw-agent-activity-name truncate text-sm font-medium">{row.name}</div>
          <div className="sgw-agent-activity-meta truncate text-[0.7rem] text-muted-foreground">
            {row.total.toLocaleString()} {row.total === 1 ? "request" : "requests"} · active {relativeTime(row.lastAt)}
          </div>
        </div>
      </div>
      <div className="sgw-agent-activity-graph">
        <Sparkline counts={row.counts} color={color} />
        <span className="sgw-agent-activity-peak">{peakLabel(row, spec)}</span>
      </div>
      <div className={cn("sgw-agent-activity-trend sgw-agent-activity-trend-col", `is-${trendKind}`)} data-trend={trendLabel(row.trend)}>
        {trendLabel(row.trend)}
        <span>{spec.priorLabel}</span>
      </div>
      <div className="text-right">
        {row.active ? (
          <span className="sgw-agent-activity-chip is-active"><i />Active</span>
        ) : (
          <span className="sgw-agent-activity-chip">Idle</span>
        )}
      </div>
    </div>
  );
}

function Sparkline({ counts, color }: { counts: number[]; color: string }) {
  const gradientId = React.useId().replace(/:/g, "");
  const pts = sparklinePoints(counts, SPARK_W, SPARK_H, 3, 12);
  if (pts.length === 0) return null;
  const line = pts.map(([x, y]) => `${x},${y}`).join(" ");
  const area = `0,${SPARK_H} ${line} ${SPARK_W},${SPARK_H}`;
  const last = pts[pts.length - 1];
  return (
    <>
    <svg
      className="sgw-agent-activity-spark"
      viewBox={`0 0 ${SPARK_W} ${SPARK_H}`}
      preserveAspectRatio="none"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={gradientId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor={color} stopOpacity="0.32" />
          <stop offset="1" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <polygon points={area} fill={`url(#${gradientId})`} />
      <polyline
        points={line}
        fill="none"
        stroke={color}
        strokeWidth="1.8"
        strokeLinejoin="round"
        strokeLinecap="round"
        vectorEffect="non-scaling-stroke"
      />
    </svg>
    {/* an svg circle would stretch into an oval with preserveAspectRatio="none" */}
    <span
      className="sgw-agent-activity-dot"
      style={{ left: `${(last[0] / SPARK_W) * 100}%`, top: `${(last[1] / SPARK_H) * 100}%`, background: color }}
    />
    </>
  );
}
