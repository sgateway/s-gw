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
  expirationStatus,
  possibleMatches,
  isStaleOrUnused,
  normalizeStaleDays,
  summarizeTally,
  type UsageRow,
  type UsageStatus
} from "@/lib/credential-usage";
import { shortHandle } from "@/lib/format";
import type { ConsoleState, HandleSummary } from "@/lib/types";

type Scope = "stale" | "all" | "expired" | "duplicates" | "reused" | "no-history";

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
  setSearch,
  stale
}: {
  state: ConsoleState;
  setCredential: (credential: HandleSummary) => void;
  search: string;
  setSearch: (value: string) => void;
  stale: boolean;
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
  const matches = useMemo(() => possibleMatches(state.handles), [state.handles]);
  const reused = useMemo(() => new Set(state.audit.filter((event) => !event.demo && event.type === "secret.matched" && event.handle).map((event) => event.handle)), [state.audit]);
  const rows = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return allRows.filter((row) => {
      if (scope === "stale" && !isStaleOrUnused(row)) return false;
      if (scope === "no-history" && row.status !== "no-history") return false;
      if (scope === "expired" && expirationStatus(row.credential.details?.expiresAt) !== "expired") return false;
      if (scope === "duplicates" && !matches.has(row.credential.handle)) return false;
      if (scope === "reused" && !reused.has(row.credential.handle)) return false;
      return rowMatches(row, needle);
    });
  }, [allRows, scope, search, matches, reused]);

  const historyNote = report?.historyStartsAt
    ? `Earliest retained record: ${dayLabel(report.historyStartsAt)}. Counts are observed completed executions, not lifetime use. History can be incomplete, and some executions may not have a completion record.`
    : report
      ? stale
        ? "The last loaded data had no request or audit history, so it could not establish which credentials were used."
        : "s-gw has no request or audit history yet, so it cannot tell which credentials were used."
      : stale
        ? "The last loaded data did not include usage data."
        : "This console did not receive usage data. Connect to a running s-gw daemon to see credential usage.";

  return (
    <div className="sgw-page-frame space-y-4 p-4 lg:p-5" data-credential-usage>
      <div className="sgw-page-heading">
        <h1 className="text-2xl font-semibold tracking-normal">Credential Usage</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Review recorded credential activity, expiry dates and possible matches. Open a credential for details. Recommendations are advisory.
        </p>
      </div>

      {stale ? <p role="status" className="rounded-md border border-amber-500/50 bg-amber-500/10 p-3 text-sm" data-usage-disconnected>Unable to refresh. Counts, rows and review suggestions use the last successfully loaded data. Reconnect and refresh before acting.</p> : null}
      <p className="text-sm text-muted-foreground" data-usage-history-note>{historyNote}</p>

      <div className="flex flex-wrap gap-2" data-usage-summary>
        {stale ? <span className="self-center text-sm font-medium">Last known counts:</span> : null}
        <Badge variant="outline" data-usage-count="total">{state.handles.length.toLocaleString()} credentials</Badge>
        {report ? <><Badge variant="outline" data-usage-count="no-use-recorded">{counts["no-use-recorded"].toLocaleString()} no use recorded</Badge>
        <Badge variant="outline" data-usage-count="stale">{counts.stale.toLocaleString()} last recorded use {staleDays}+ days ago</Badge>
        <Badge variant="outline" data-usage-count="active">{counts.active.toLocaleString()} other recorded use</Badge></> : <Badge variant="outline">Usage unavailable</Badge>}
        <Button size="sm" variant="outline" onClick={() => setScope("no-history")}>{counts["no-history"].toLocaleString()} with unknown history</Button>
      </div>

      <p className="text-sm text-muted-foreground">Review candidates include credentials with no retained use record as well as those with an older recorded use. No recorded use does not prove a credential was never used. A retained last-use date does not prove continuous inactivity. Check dependencies before deleting a credential. Archive is not available. Expiry is a user-entered date, not a provider verification. Matching names and metadata indicate possible duplicates only; retained audit handle matches are separate and may be incomplete.</p>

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
          <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Which credentials">
            <Button size="sm" variant={scope === "stale" ? "default" : "outline"} data-usage-scope="stale" aria-pressed={scope === "stale"} onClick={() => setScope("stale")}>
              Review candidates
            </Button>
            <Button size="sm" variant={scope === "expired" ? "default" : "outline"} aria-pressed={scope === "expired"} onClick={() => setScope("expired")}>Expired dates</Button>
            <Button size="sm" variant={scope === "duplicates" ? "default" : "outline"} aria-pressed={scope === "duplicates"} onClick={() => setScope("duplicates")}>Possible matches</Button>
            <Button size="sm" variant={scope === "reused" ? "default" : "outline"} aria-pressed={scope === "reused"} onClick={() => setScope("reused")}>Handle reuse</Button>
            <Button size="sm" variant={scope === "no-history" ? "default" : "outline"} aria-pressed={scope === "no-history"} onClick={() => setScope("no-history")}>Unknown history</Button>
            <Button size="sm" variant={scope === "all" ? "default" : "outline"} data-usage-scope="all" aria-pressed={scope === "all"} onClick={() => setScope("all")}>
              All
            </Button>
          </div>
          <label className="flex items-center gap-2 text-sm text-muted-foreground">
            Last recorded use at least
            <Input
              type="number"
              min={1}
              max={3650}
              value={daysInput}
              onChange={(event) => setDaysInput(event.target.value)}
              className="h-8 w-20"
              aria-label="Days since last recorded use"
              data-usage-stale-days
            />
            days
          </label>
          <div className="sgw-event-count">{rows.length.toLocaleString()} {stale ? "last known shown" : "shown"}</div>
        </div>

        <div className="sgw-event-table-wrap">
          <Table className="sgw-event-table min-w-[920px]" data-usage-table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-[26%]">Credential</TableHead>
                <TableHead className="w-[22%]">Status</TableHead>
                <TableHead className="min-w-[110px] text-right">Recorded uses</TableHead>
                <TableHead className="min-w-[240px]">{stale ? "Last known review" : "Review"}</TableHead>
                <TableHead>Agents</TableHead>
                <TableHead>Commands</TableHead>
                <TableHead className="min-w-[140px] text-right">Last recorded use</TableHead>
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
                    <button type="button" className="block truncate text-left underline-offset-2 hover:underline focus-visible:outline focus-visible:outline-2" onClick={(event) => { event.stopPropagation(); setCredential(row.credential); }}>{row.credential.name}</button>
                    <span className="block truncate font-mono text-xs text-muted-foreground">{shortHandle(row.credential.handle)}</span>
                  </TableCell>
                  <TableCell>
                    <Badge variant={statusVariant[row.status]} className="whitespace-normal text-left" data-usage-label>{stale ? `Last known: ${row.label}` : row.label}</Badge>
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{row.usage ? row.usage.useCount.toLocaleString() : "-"}</TableCell>
                  <TableCell className="text-xs">
                    {expirationStatus(row.credential.details?.expiresAt) === "expired" ? <div>Expiry date passed: {row.credential.details?.expiresAt}. Verify and rotate or remove if no longer needed.</div> : null}
                    {expirationStatus(row.credential.details?.expiresAt) === "current" ? <div>Declared expiry: {row.credential.details?.expiresAt}.</div> : null}
                    {expirationStatus(row.credential.details?.expiresAt) === "missing" ? <div>No expiry date recorded.</div> : null}
                    {expirationStatus(row.credential.details?.expiresAt) === "invalid" ? <div>Invalid expiry date. Check credential details.</div> : null}
                    {matches.has(row.credential.handle) ? <div>Possible metadata matches: {matches.get(row.credential.handle)?.map((match) => <button key={match.handle} type="button" className="mr-2 underline focus-visible:outline focus-visible:outline-2" onClick={(event) => { event.stopPropagation(); setCredential(match); }}>{match.name} ({shortHandle(match.handle)})</button>)} Compare purpose before any removal.</div> : null}
                    {reused.has(row.credential.handle) ? <div>Existing handle matched during enrollment or storage migration.</div> : null}
                    {isStaleOrUnused(row) ? <div>Review dependencies before considering deletion.</div> : null}
                  </TableCell>
                  <TableCell className="truncate text-xs sm:text-sm" title={summarizeTally(row.usage?.agents, 99)}>{summarizeTally(row.usage?.agents)}</TableCell>
                  <TableCell className="truncate font-mono text-xs" title={summarizeTally(row.usage?.commands, 99)}>{summarizeTally(row.usage?.commands)}</TableCell>
                  <TableCell className="text-right text-muted-foreground">{row.usage?.lastUsedAt ? dayLabel(row.usage.lastUsedAt) : "-"}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          {rows.length === 0 ? (
            <div className="space-y-2 py-8 text-center text-sm text-muted-foreground">
              <p>{search.trim() ? "No credentials match this search and filter." : scope === "stale" && !report ? "Usage data is unavailable for review candidates." : scope === "all" ? "No credentials to show." : `No credentials match the ${scopeLabel(scope)} filter.`}</p>
              {search.trim() || scope !== "all" ? <Button size="sm" variant="outline" onClick={() => { setSearch(""); setScope("all"); }}>Clear search and show all credentials</Button> : null}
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

function scopeLabel(scope: Scope): string {
  const labels: Record<Scope, string> = { stale: "review candidates", all: "all", expired: "expired dates", duplicates: "possible matches", reused: "handle reuse", "no-history": "unknown history" };
  return labels[scope];
}
