import { useCallback, useEffect, useMemo, useState } from "react";
import { Copy, Download, ExternalLink, FileText, RefreshCw, Send } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import {
  exportIssues,
  getIssueSubmission,
  getIssueSummary,
  isLiveConsole,
  linkIssueUrl,
  listIssues,
  markIssueOpened,
  recheckIssue,
  setIssueStatus
} from "@/lib/api";
import { relativeTime } from "@/lib/format";
import type { IssueReportRecord, IssueReportStatus, IssueSubmissionPreview, IssueSummary } from "@/lib/types";

// "opened" is set by the Submit button; a person picks it or "submitted" by confirming
const STATUSES: IssueReportStatus[] = ["open", "opened", "submitted", "done", "dismissed"];

type Filter = IssueReportStatus | "all";

type Preview = { issue: IssueReportRecord; submission: IssueSubmissionPreview };

export function IssuesView({ search }: { search: string }) {
  const live = isLiveConsole();
  const [issues, setIssues] = useState<IssueReportRecord[]>([]);
  const [loaded, setLoaded] = useState(!live);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState<Filter>("open");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [exported, setExported] = useState<{ label: string; markdown: string } | null>(null);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [busy, setBusy] = useState(false);
  const [summary, setSummary] = useState<IssueSummary | null>(null);

  const load = useCallback(async () => {
    if (!live) return;
    try {
      const [list, counts] = await Promise.all([listIssues(), getIssueSummary()]);
      setIssues(list);
      setSummary(counts);
      setError("");
    } catch (err) {
      setError(errorText(err));
    } finally {
      setLoaded(true);
    }
  }, [live]);

  useEffect(() => {
    void load();
  }, [load]);

  const rows = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return issues.filter((item) => {
      if (filter !== "all" && item.status !== filter) return false;
      if (!needle) return true;
      return `${item.title} ${item.agentName} ${item.kind}`.toLowerCase().includes(needle);
    });
  }, [issues, filter, search]);

  const selected = issues.find((item) => item.id === selectedId) || null;

  const replace = (updated: IssueReportRecord) => {
    setIssues((current) => current.map((entry) => entry.id === updated.id ? updated : entry));
  };

  const changeStatus = async (item: IssueReportRecord, status: IssueReportStatus) => {
    if (busy || item.status === status) return;
    setBusy(true);
    try {
      replace(await setIssueStatus(item.id, status));
      setError("");
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const runExport = async (target: { id?: string; status?: Filter }, label: string) => {
    try {
      const result = await exportIssues(target);
      setExported({ label, markdown: result.markdown });
      setError("");
    } catch (err) {
      setError(errorText(err));
    }
  };

  const openPreview = async (issue: IssueReportRecord) => {
    try {
      setPreview({ issue, submission: await getIssueSubmission(issue.id) });
      setError("");
    } catch (err) {
      setError(errorText(err));
    }
  };

  // Opened from the click itself so the browser does not treat it as a popup.
  const confirmSubmit = async () => {
    if (!preview) return;
    window.open(preview.submission.url, "_blank", "noopener,noreferrer");
    const issue = preview.issue;
    setPreview(null);
    try {
      replace(await markIssueOpened(issue.id));
      setSelectedId(issue.id);
      setError("");
    } catch (err) {
      setError(errorText(err));
    }
  };

  const runRecheck = async (item: IssueReportRecord) => {
    if (busy) return;
    setBusy(true);
    try {
      replace((await recheckIssue(item.id)).report);
      setError("");
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const saveLink = async (item: IssueReportRecord, url: string) => {
    try {
      replace(await linkIssueUrl(item.id, url));
      setError("");
      return true;
    } catch (err) {
      setError(errorText(err));
      return false;
    }
  };

  return (
    <div className="space-y-4" data-issues>
      <p className="text-sm text-muted-foreground">
        Fix and feature requests that agents filed instead of working around s-gw. They stay on this machine until you submit one.
        Submit opens a prefilled issue on GitHub in your browser, and you post it there under your own account.
      </p>

      <div className="flex flex-wrap items-center gap-2">
        {([...STATUSES, "all"] as Filter[]).map((value) => (
          <Button
            key={value}
            size="sm"
            variant={filter === value ? "default" : "outline"}
            aria-pressed={filter === value}
            data-issue-filter={value}
            onClick={() => setFilter(value)}
          >
            {labelFor(value)}
          </Button>
        ))}
        <div className="ml-auto flex gap-2">
          <Button size="sm" variant="outline" className="gap-2" onClick={() => void load()} disabled={!live}>
            <RefreshCw className="h-4 w-4" /> Refresh
          </Button>
          <Button
            size="sm"
            variant="outline"
            className="gap-2"
            data-issue-export="list"
            disabled={!live || rows.length === 0}
            onClick={() => void runExport({ status: filter }, `${labelFor(filter)} issues`)}
          >
            <FileText className="h-4 w-4" /> Export as Markdown
          </Button>
        </div>
      </div>

      {error ? <p className="text-sm text-destructive" role="alert" data-issue-error>{error}</p> : null}

      {summary && summary.overflow.refused > 0 ? (
        <p className="rounded-md border border-amber-500/40 px-3 py-2 text-sm" role="status" data-issue-overflow>
          The issue list is full ({summary.total} of {summary.limit}). {summary.overflow.refused} new{" "}
          {summary.overflow.refused === 1 ? "issue was" : "issues were"} refused
          {summary.overflow.lastRefusedAt ? `, the last ${relativeTime(summary.overflow.lastRefusedAt)}` : ""}. Mark some done or dismissed to make room.
        </p>
      ) : null}

      <Card>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Kind</TableHead>
                <TableHead>Title</TableHead>
                <TableHead>Agent</TableHead>
                <TableHead className="text-right">Repeats</TableHead>
                <TableHead>Last reported</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="text-right">Action</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((item) => (
                <TableRow
                  key={item.id}
                  data-issue-row={item.id}
                  className="cursor-pointer"
                  aria-selected={item.id === selectedId}
                  onClick={() => setSelectedId(item.id === selectedId ? null : item.id)}
                >
                  <TableCell><Badge variant={item.kind === "fix" ? "secondary" : "outline"}>{item.kind === "fix" ? "Fix" : "Feature"}</Badge></TableCell>
                  <TableCell className="max-w-[28rem] truncate font-medium" title={item.title}>
                    {item.title}
                    {item.credentialCheck === "pending" ? <Badge variant="outline" className="ml-2" data-issue-unchecked>Not yet checked</Badge> : null}
                  </TableCell>
                  <TableCell>{item.agentName}</TableCell>
                  <TableCell className="text-right tabular-nums">{item.repeatCount}</TableCell>
                  <TableCell title={item.lastReportedAt}>{relativeTime(item.lastReportedAt)}</TableCell>
                  <TableCell data-issue-status>{labelFor(item.status)}</TableCell>
                  <TableCell className="text-right">
                    <Button
                      size="sm"
                      variant="outline"
                      className="gap-1"
                      data-issue-submit-row={item.id}
                      onClick={(event) => {
                        event.stopPropagation();
                        void openPreview(item);
                      }}
                    >
                      <Send className="h-3.5 w-3.5" /> Submit
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
              {rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={7} className="py-8 text-center text-sm text-muted-foreground" data-issue-empty>
                    {emptyMessage(live, loaded, filter)}
                  </TableCell>
                </TableRow>
              ) : null}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      {selected ? (
        <IssueDetail
          key={selected.id}
          issue={selected}
          busy={busy}
          onStatus={(status) => void changeStatus(selected, status)}
          onExport={() => void runExport({ id: selected.id }, selected.title)}
          onSubmit={() => void openPreview(selected)}
          onRecheck={() => void runRecheck(selected)}
          onLink={(url) => saveLink(selected, url)}
        />
      ) : null}

      {exported ? <ExportPanel label={exported.label} markdown={exported.markdown} onClose={() => setExported(null)} /> : null}

      <SubmitPreviewDialog preview={preview} onCancel={() => setPreview(null)} onConfirm={() => void confirmSubmit()} />
    </div>
  );
}

function IssueDetail({
  issue,
  busy,
  onStatus,
  onExport,
  onSubmit,
  onRecheck,
  onLink
}: {
  issue: IssueReportRecord;
  busy: boolean;
  onStatus: (status: IssueReportStatus) => void;
  onExport: () => void;
  onSubmit: () => void;
  onRecheck: () => void;
  onLink: (url: string) => Promise<boolean>;
}) {
  const [linkDraft, setLinkDraft] = useState("");
  const sections: Array<[string, string | undefined]> = [
    [issue.kind === "fix" ? "What happened" : "What is missing", issue.whatHappened],
    ["Steps to reproduce", issue.stepsToReproduce],
    ["Expected", issue.expected],
    ["Actual", issue.actual],
    ["What was tried", issue.tried]
  ];
  return (
    <Card data-issue-detail={issue.id}>
      <CardHeader className="space-y-1">
        <CardTitle className="text-base">{issue.title}</CardTitle>
        <p className="text-xs text-muted-foreground">
          {issue.kind === "fix" ? "Fix request" : "Feature request"} from {issue.agentName}. s-gw {issue.sgwVersion} on {issue.osFamily}.
          First reported {relativeTime(issue.createdAt)}{issue.repeatCount > 1 ? `, seen ${issue.repeatCount} times` : ""}.
          {issue.openedAt ? ` Opened on GitHub ${relativeTime(issue.openedAt)}.` : ""}
          {issue.submittedAt ? ` Submitted ${relativeTime(issue.submittedAt)}.` : ""}
        </p>
        {issue.credentialCheck === "pending" ? (
          <p className="text-xs text-amber-500" data-issue-unchecked-note>
            Not yet checked against stored credentials: s-gw was locked, or could not read a stored credential, when it was filed. Submit runs the comparison and stays blocked until it can. If Submit refuses it, Re-check runs it through the guard again and masks what matches.
          </p>
        ) : null}
      </CardHeader>
      <CardContent className="space-y-4">
        {sections.filter(([, body]) => Boolean(body)).map(([heading, body]) => (
          <div key={heading}>
            <h3 className="text-sm font-medium">{heading}</h3>
            <p className="mt-1 whitespace-pre-wrap text-sm text-muted-foreground">{body}</p>
          </div>
        ))}
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm">Status</span>
          {STATUSES.map((status) => (
            <Button
              key={status}
              size="sm"
              variant={issue.status === status ? "default" : "outline"}
              aria-pressed={issue.status === status}
              data-issue-set-status={status}
              disabled={busy}
              onClick={() => onStatus(status)}
            >
              {labelFor(status)}
            </Button>
          ))}
          <div className="ml-auto flex gap-2">
            <Button
              size="sm"
              variant="outline"
              className="gap-2"
              data-issue-recheck={issue.id}
              disabled={busy}
              title="Run the saved text through the privacy guard again, masking anything that matches a stored credential now"
              onClick={onRecheck}
            >
              <RefreshCw className="h-4 w-4" /> Re-check
            </Button>
            <Button size="sm" variant="outline" className="gap-2" data-issue-export="one" onClick={onExport}>
              <FileText className="h-4 w-4" /> Export as Markdown
            </Button>
            <Button size="sm" className="gap-2" data-issue-submit={issue.id} onClick={onSubmit}>
              <Send className="h-4 w-4" /> Submit
            </Button>
          </div>
        </div>
        {issue.status === "opened" ? (
          <div className="flex flex-wrap items-center gap-2 rounded-md border px-3 py-2 text-sm" data-issue-opened-note>
            <span>The GitHub draft was opened. Did you submit it there?</span>
            <Button size="sm" variant="outline" data-issue-confirm-submitted disabled={busy} onClick={() => onStatus("submitted")}>
              Yes, I submitted it
            </Button>
            <span className="text-muted-foreground">Or paste the created issue link below.</span>
          </div>
        ) : null}
        {issue.issueUrl ? (
          <p className="text-sm">
            GitHub issue:{" "}
            <a href={issue.issueUrl} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 underline" data-issue-link>
              {issue.issueUrl.replace("https://github.com/", "")} <ExternalLink className="h-3.5 w-3.5" />
            </a>{" "}
            <span className="text-xs text-muted-foreground" data-issue-link-unverified>(link not verified: s-gw only checks its format)</span>
          </p>
        ) : null}
        {issue.status === "opened" || issue.status === "submitted" || issue.issueUrl ? (
          <form
            className="flex flex-wrap items-center gap-2"
            onSubmit={(event) => {
              event.preventDefault();
              void onLink(linkDraft).then((ok) => {
                if (ok) setLinkDraft("");
              });
            }}
          >
            <Input
              value={linkDraft}
              onChange={(event) => setLinkDraft(event.target.value)}
              placeholder="https://github.com/sgateway/s-gw/issues/123"
              aria-label="Created GitHub issue URL"
              className="max-w-md"
              data-issue-link-input
            />
            <Button size="sm" variant="outline" type="submit" disabled={!linkDraft.trim()} data-issue-link-save>
              Save issue link
            </Button>
          </form>
        ) : null}
      </CardContent>
    </Card>
  );
}

function SubmitPreviewDialog({ preview, onCancel, onConfirm }: { preview: Preview | null; onCancel: () => void; onConfirm: () => void }) {
  const [copied, setCopied] = useState(false);
  useEffect(() => setCopied(false), [preview]);
  const submission = preview?.submission;
  return (
    <Dialog open={Boolean(preview)} onOpenChange={(open) => { if (!open) onCancel(); }}>
      <DialogContent className="max-h-[calc(100vh-48px)] w-[min(720px,calc(100vw-24px))] overflow-y-auto sm:max-w-none" data-issue-preview>
        <DialogHeader>
          <DialogTitle>Submit to the s-gw maintainers on GitHub</DialogTitle>
          <DialogDescription data-issue-preview-warning>{submission?.warning}</DialogDescription>
        </DialogHeader>
        {submission ? (
          <div className="space-y-3">
            <p className="text-sm">
              Opening the link sends its title and body to <span className="font-medium">github.com/sgateway/s-gw</span> before you submit the issue.
              Nothing is posted as an issue until you click Submit on GitHub.
            </p>
            <div>
              <h3 className="text-sm font-medium">Title</h3>
              <p className="mt-1 rounded-md border px-3 py-2 text-sm" data-issue-preview-title>{submission.title}</p>
            </div>
            <div>
              <h3 className="text-sm font-medium">Body</h3>
              <Textarea readOnly value={submission.body} rows={12} className="mt-1 font-mono text-xs" aria-label="Issue body" data-issue-preview-body />
            </div>
            {submission.trimmed ? (
              <div data-issue-preview-trimmed>
                <p className="text-sm text-amber-500">The body above is trimmed to fit the link. Review the full body below before copying it to GitHub.</p>
                <Textarea readOnly value={submission.fullBody} rows={12} className="mt-1 font-mono text-xs" aria-label="Full issue body" data-issue-preview-full-body />
              </div>
            ) : null}
          </div>
        ) : null}
        <DialogFooter className="gap-2">
          <Button
            variant="outline"
            className="gap-2"
            data-issue-copy-body
            onClick={() => {
              if (!submission) return;
              void navigator.clipboard.writeText(submission.fullBody).then(() => setCopied(true), () => setCopied(false));
            }}
          >
            <Copy className="h-4 w-4" /> {copied ? "Copied" : "Copy body"}
          </Button>
          <Button variant="ghost" onClick={onCancel}>Cancel</Button>
          <Button className="gap-2" data-issue-confirm-submit onClick={onConfirm}>
            <ExternalLink className="h-4 w-4" /> Open on GitHub
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function ExportPanel({ label, markdown, onClose }: { label: string; markdown: string; onClose: () => void }) {
  const [copied, setCopied] = useState(false);
  const download = () => {
    const url = URL.createObjectURL(new Blob([markdown], { type: "text/markdown" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = "s-gw-issues.md";
    link.click();
    // give the browser a moment to start the download before the URL goes away
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(markdown);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };
  return (
    <Card data-issue-markdown-panel>
      <CardHeader className="flex flex-row items-center justify-between space-y-0">
        <CardTitle className="text-base">Markdown: {label}</CardTitle>
        <div className="flex gap-2">
          <Button size="sm" variant="outline" className="gap-2" onClick={() => void copy()}>
            <Copy className="h-4 w-4" /> {copied ? "Copied" : "Copy"}
          </Button>
          <Button size="sm" variant="outline" className="gap-2" onClick={download}>
            <Download className="h-4 w-4" /> Download
          </Button>
          <Button size="sm" variant="ghost" onClick={onClose}>Close</Button>
        </div>
      </CardHeader>
      <CardContent>
        <Textarea readOnly value={markdown} rows={14} className="font-mono text-xs" data-issue-markdown aria-label="Exported Markdown" />
      </CardContent>
    </Card>
  );
}

function labelFor(value: Filter): string {
  if (value === "all") return "All";
  return value.charAt(0).toUpperCase() + value.slice(1);
}

function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function emptyMessage(live: boolean, loaded: boolean, filter: Filter): string {
  if (!live) return "Connect to a running s-gw console to see issues.";
  if (!loaded) return "Loading issues...";
  return filter === "all" ? "No issues have been filed yet." : `No ${filter} issues.`;
}
