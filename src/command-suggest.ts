// Suggest a fix when someone fat-fingers a command on first run (`s-gw statu`,
// `s-gw secrets list`). Kept out of cli.ts so it can be unit-tested without importing
// the CLI entry point, which runs main() on import.

// Public commands and their aliases.
export const KNOWN_COMMANDS = [
  "init",
  "setup",
  "status",
  "start",
  "stop",
  "doctor",
  "update check",
  "update plan",
  "update install",
  "console",
  "help",
  "mcp",
  "app open",
  "app app-path",
  "app install",
  "app refresh-services",
  "app refresh-agents",
  "guard status",
  "guard doctor",
  "guard run",
  "run",
  "service install",
  "service start",
  "service stop",
  "service status",
  "service uninstall",
  "menubar open",
  "menubar install",
  "menubar start",
  "menubar stop",
  "menubar status",
  "menubar uninstall",
  "menubar app-path",
  "helper open",
  "helper app-path",
  "helper install",
  "helper start",
  "helper stop",
  "helper status",
  "helper uninstall",
  "unlock status",
  "unlock keychain set",
  "unlock keychain delete",
  "unlock keychain repair",
  "secret add",
  "secret add-1password",
  "secret list",
  "secret delete",
  "secret remove",
  "secret add-keychain",
  "secret add-kc",
  "secret add-op",
  "secret allow-command",
  "secret allow-destination",
  "secret set-inject-env",
  "onepassword status",
  "onepassword import",
  "onepassword capture",
  "aws plan",
  "aws path",
  "aws request",
  "aws run",
  "approval settings",
  "approval set",
  "approval grants",
  "approval revoke",
  "approval clear",
  "approval get",
  "approval list",
  ...["policy", "policies"].flatMap((noun) =>
    ["list", "add", "update", "edit", "arrange", "organize", "delete", "remove", "enable", "disable"].map((verb) => `approval ${noun} ${verb}`)
  ),
  "ssh request",
  "ssh run",
  "ssh close",
  "scan-file",
  "agent list",
  "agent status",
  "agent install",
  "agent uninstall",
  "agent show",
  "agent mcp-snippet",
  "agent codeguard-plan",
  "request env-command",
  "run env-command",
  "requests",
  "requests cleanup",
  "store backups",
  "store backup",
  "approve",
  "approve-policy",
  "deny",
  "execute",
  "execute-next",
  "browser-enrollment request",
  "browser-enrollment enable",
  "browser-enrollment disable",
  "browser-enrollment status",
  "browser-enrollment list",
  "browser-enrollment approve",
  "browser-enrollment deny",
  "browser-enrollment cancel",
  "browser-enrollment policy list",
  "browser-enrollment policy add",
  "browser-enrollment policy delete",
  "browser-enrollment doctor",
  "browser-enrollment serve",
  "browser-enrollment install-host",
  "browser-enrollment uninstall-host",
  "issues add",
  "issues list",
  "issues show",
  "issues status",
  "issues link",
  "issues recheck",
  "issues export",
  "issues submit",
  "issue add",
  "issue list",
  "issue show",
  "issue status",
  "issue link",
  "issue recheck",
  "issue export",
  "issue submit"
];

export function unknownCommandMessage(command: string[]): string {
  const suggestions = suggestCommands(command);
  const tail = suggestions.length
    ? ` Did you mean: ${suggestions.map((s) => `s-gw ${s}`).join(", ")}? Run \`s-gw help\` for all commands.`
    : " Run `s-gw help` to see all commands.";
  return `Unknown command.${tail}`;
}

// Ignore trailing arguments while scoring each command's own number of words.
export function suggestCommands(command: string[], limit = 3): string[] {
  const input = command.slice(0, 3).map((word) => word.slice(0, 128).toLowerCase());
  const typed = (input[0] || "").trim();
  if (!typed) {
    return [];
  }

  const first = typed;
  if (command.length === 1 && !KNOWN_COMMANDS.includes(first)) {
    const sameNoun = KNOWN_COMMANDS.filter((candidate) => candidate.startsWith(`${first} `));
    const closeStandalone = KNOWN_COMMANDS.some((candidate) => !candidate.includes(" ") && editDistance(first, candidate) <= 1);
    if (sameNoun.length && !closeStandalone) return sameNoun.slice(0, limit);
  }

  const scored = KNOWN_COMMANDS.map((candidate) => {
    const words = candidate.split(" ");
    const phrase = input.slice(0, words.length).join(" ");
    let distance = editDistance(phrase, candidate);
    if (words.length === 1) distance = editDistance(first, candidate);
    if (words.length > 1 && first !== words[0]) {
      const withoutNoun = input.slice(0, words.length - 1).join(" ");
      distance = Math.min(distance, editDistance(withoutNoun, words.slice(1).join(" ")) + 1);
    }
    const sameNoun = words.length > 1 && (
      words[0] === first ||
      (input.length > 1 && editDistance(first, words[0]) <= 1 && editDistance(input[1], words[1]) <= 1)
    );
    return { candidate, distance, sameNoun };
  });

  const threshold = Math.max(2, Math.ceil(typed.length / 3) + 1);
  const hasCloseNoun = scored.some((entry) => entry.sameNoun && entry.distance <= threshold);
  scored.sort((a, b) => {
    if (hasCloseNoun && a.sameNoun !== b.sameNoun) return a.sameNoun ? -1 : 1;
    return a.distance - b.distance;
  });

  const best = scored[0]?.distance ?? Infinity;
  if (best <= threshold) {
    // Keep only suggestions within 1 edit of the best match so a clear winner
    // (`deny` for `deni`) isn't diluted by weaker, coincidental matches.
    const matches = scored
      .filter((entry) => entry.distance <= Math.min(threshold, best + 1))
      .map((entry) => entry.candidate)
      .slice(0, limit);
    if (matches.length) return matches;
  }

  // No close match — if the noun is real, list its subcommands so a user who typed
  // `s-gw secret` (forgetting `add`/`list`) still gets pointed the right way.
  if (first) {
    const sameNoun = KNOWN_COMMANDS.filter((candidate) => candidate.split(" ")[0] === first && candidate !== first);
    if (sameNoun.length) {
      return sameNoun.slice(0, limit);
    }
  }

  return [];
}

// Plain Levenshtein. Small command set, runs once on an error path — clarity over cleverness.
function editDistance(a: string, b: string): number {
  const rows = a.length + 1;
  const cols = b.length + 1;
  const dist = Array.from({ length: rows }, () => new Array<number>(cols).fill(0));
  for (let i = 0; i < rows; i += 1) {
    dist[i][0] = i;
  }
  for (let j = 0; j < cols; j += 1) {
    dist[0][j] = j;
  }

  for (let i = 1; i < rows; i += 1) {
    for (let j = 1; j < cols; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dist[i][j] = Math.min(dist[i - 1][j] + 1, dist[i][j - 1] + 1, dist[i - 1][j - 1] + cost);
    }
  }

  return dist[rows - 1][cols - 1];
}
