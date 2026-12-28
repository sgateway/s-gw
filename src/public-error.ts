// An error whose message was written to be shown to a console client as is.
// Anything else that reaches the console is reported with a generic message,
// because plain errors can carry local paths and helper output.
export class PublicError extends Error {
  constructor(message: string, readonly status?: number) {
    super(message);
    this.name = "PublicError";
  }
}
