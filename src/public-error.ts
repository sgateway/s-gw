// An error whose message was written to be shown to a console client as is.
// Anything else that reaches the console is reported with a generic message,
// because plain errors can carry local paths and helper output.
// clientMessage, when set, is what the console sends instead; the CLI and logs
// keep the full message.
export class PublicError extends Error {
  constructor(message: string, readonly status?: number, readonly clientMessage?: string) {
    super(message);
    this.name = "PublicError";
  }
}
