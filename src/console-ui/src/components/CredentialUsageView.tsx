import { useMemo, useState } from "react";
import { Search } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  DEFAULT_STALE_DAYS,
  buildUsageRows,
  dayLabel,
  isStaleOrUnused,
  normalizeStaleDays,
  summarizeTally,
  type UsageRow,
  type UsageStatus
} from "@/lib/credential-usage";
import { shortHandle } from "@/lib/format";
import type { ConsoleState, HandleSummary } from "@/lib/types";

type Scope = "stale" | "all";

const statusVariant: Record<UsageStatus, "destructive" | "secondary" | "outline"> = {
  "never-used": "destructive",
  "no-use-recorded": "secondary",
  stale: "secondary",
  "no-history": "outline",
  active: "outline"
};

export function CredentialUsageView({
  state,
  setCredential,
  search,
  setSearch
}: {
  state: ConsoleState;
  setCredential: (credential: HandleSummary) => void;
  search: string;
  setSearch: (value: string) => void;
}) {
  const [daysInput, setDaysInput] = useState(String(DEFAULT_STALE_DAYS));
  const [scope, setScope] = useState<Scope>("stale");
  const staleDays = normalizeStaleDays(daysInput);
  const report = state.credentialUsage;

  const allRows = useMemo(
    () => buildUsageRows(state.handles, report, staleDays),
    [state.handles, report, staleDays]
  );
  const counts = useMemo(() => countStatuses(allRows), [allRows]);
  const rows = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return allRows.filter((row) => {
      if (scope === "stale" && !isStaleOrUnused(row)) return false;
      return rowMatches(row, needle);
    });
  }, [allRows, scope, search]);

  const historyNote = report?.historyStartsAt
    ? `s-gw history starts ${dayLabel(report.historyStartsAt)}. Uses are completed executions in the request and audit history; anything run outside s-gw is not counted.`
    : report
      ? "s-gw has no request or audit history yet, so it cannot tell which credentials were used."
      : "This console did not receive usage data. Connect to a running s-gw daemon to see credential usage.";

  return (
    <div className="sgw-page-frame space-y-4 p-4 lg:p-5" data-credential-usage>
      <div className="sgw-page-heading">
        <h1 className="text-2xl font-semibold tracking-normal">Credential Usage</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          When each credential was last used, by which agents and commands, and which ones look stale. Open a credential to edit or delete it.
        </p>
      </div>

      <p className="text-sm text-muted-foreground" data-usage-history-note>{historyNote}</p>

      <div className="flex flex-wrap gap-2" data-usage-summary>
        <Badge variant="outline" data-usage-count="total">{state.handles.length.toLocaleString()} credentials</Badge>
        <Badge variant="outline" data-usage-count="never-used">{counts["never-used"].toLocaleString()} never used</Badge>
        <Badge variant="outline" data-usage-count="no-use-recorded">{counts["no-use-recorded"].toLocaleString()} no use recorded</Badge>
        <Badge variant="outline" data-usage-count="stale">{counts.stale.toLocaleString()} not used in {staleDays}+ days</Badge>
        <Badge variant="outline" data-usage-count="active">{counts.active.toLocaleString()} used recently</Badge>
      </div>

      <div className="sgw-event-log-card">
        <div className="sgw-event-log-toolbar flex-wrap gap-2">
          <div className="sgw-event-query">
            <Search className="h-4 w-4" />
            <Input
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Search credentials, agents, commands"
              className="sgw-event-query-input"
              aria-label="Search credential usage"
            />
          </div>
          <div className="flex items-center gap-1" role="group" aria-label="Which credentials">
            <Button size="sm" variant={scope === "stale" ? "default" : "outline"} data-usage-scope="stale" aria-pressed={scope === "stale"} onClick={() => setScope("stale")}>
              Stale or unused
            </Button>
            <Button size="sm" variant={scope === "all" ? "default" : "outline"} data-usage-scope="all" aria-pressed={scope === "all"} onClick={() => setScope("all")}>
              All
            </Button>
          </div>
          <label className="flex items-center gap-2 text-sm text-muted-foreground">
            Not used in
            <Input
              type="number"
              min={1}
              max={3650}
              value={daysInput}
              onChange={(event) => setDaysInput(event.target.value)}
              className="h-8 w-20"
              aria-label="Stale after days"
              data-usage-stale-days
            />
            days
          </label>
          <div className="sgw-event-count">{rows.length.toLocaleString()} shown</div>
        </div>

        <div className="sgw-event-table-wrap">
          <Table className="sgw-event-table" data-usage-table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-[26%]">Credential</TableHead>
                <TableHead className="w-[22%]">Status</TableHead>
                <TableHead className="w-[70px] text-right">Uses</TableHead>
                <TableHead>Agents</TableHead>
                <TableHead>Commands</TableHead>
                <TableHead className="w-[110px] text-right">Last used</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((row) => (
                <TableRow
                  key={row.credential.handle}
                  className="sgw-event-row cursor-pointer"
                  data-usage-row={row.status}
                  data-usage-handle={row.credential.handle}
                  onClick={() => setCredential(row.credential)}
                >
                  <TableCell className="font-medium" title={row.credential.handle}>
                    <span className="block truncate">{row.credential.name}</span>
                    <span className="block truncate font-mono text-xs text-muted-foreground">{shortHandle(row.credential.handle)}</span>
                  </TableCell>
                  <TableCell>
                    <Badge variant={statusVariant[row.status]} className="whitespace-normal text-left" data-usage-label>{row.label}</Badge>
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{(row.usage?.useCount ?? 0).toLocaleString()}</TableCell>
                  <TableCell className="truncate text-xs sm:text-sm" title={summarizeTally(row.usage?.agents, 99)}>{summarizeTally(row.usage?.agents)}</TableCell>
                  <TableCell className="truncate font-mono text-xs" title={summarizeTally(row.usage?.commands, 99)}>{summarizeTally(row.usage?.commands)}</TableCell>
                  <TableCell className="text-right text-muted-foreground">{row.usage?.lastUsedAt ? dayLabel(row.usage.lastUsedAt) : "-"}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          {rows.length === 0 ? (
            <div className="py-8 text-center text-sm text-muted-foreground">
              {scope === "stale" && !search.trim() ? `No credentials are unused or idle for ${staleDays}+ days.` : "No credentials match your search."}
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}

function countStatuses(rows: UsageRow[]): Record<UsageStatus, number> {
  const counts: Record<UsageStatus, number> = { "never-used": 0, "no-use-recorded": 0, stale: 0, "no-history": 0, active: 0 };
  for (const row of rows) counts[row.status] += 1;
  return counts;
}

function rowMatches(row: UsageRow, needle: string): boolean {
  if (!needle) return true;
  const values = [row.credential.name, row.credential.handle, row.credential.type, row.label];
  for (const item of row.usage?.agents || []) values.push(item.name);
  for (const item of row.usage?.commands || []) values.push(item.name);
  return values.some((value) => String(value || "").toLowerCase().includes(needle));
}
