/** Every error this package raises about a decision. All of them mean "no". */
export class MarshalError extends Error {
  override get name(): string {
    return this.constructor.name;
  }
}

/** Marshal refused the call. */
export class MarshalDenied extends MarshalError {
  constructor(readonly reason: string) {
    super(`Marshal refused: ${reason}`);
  }
}

/** A person has to approve the call. The same call is allowed once they have. */
export class MarshalPending extends MarshalError {
  constructor(
    readonly approvalId: string,
    readonly reason: string,
  ) {
    super(`waiting for approval ${approvalId}: ${reason}`);
  }
}

/** No usable answer: unreachable, timed out, cancelled, an HTTP error or an unreadable reply. */
export class MarshalUnavailable extends MarshalError {
  /** The HTTP status, when the server answered with something other than 200. */
  readonly status: number | undefined;

  constructor(what: string, options: { status?: number; cause?: unknown } = {}) {
    super(`Marshal is unavailable: ${what}`, { cause: options.cause });
    this.status = options.status;
  }
}

/**
 * The tool ran, but its result could not be cleared, so you don't get it.
 * Do not run the tool again just because of this error. `cause` says why.
 */
export class MarshalResultWithheld extends MarshalError {
  constructor(cause: unknown) {
    const why = cause instanceof Error ? cause.message : String(cause);
    super(`the tool already ran, but its result was withheld (${why})`, { cause });
  }
}
