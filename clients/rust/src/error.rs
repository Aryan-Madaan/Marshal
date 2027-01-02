use std::fmt;

/// Why Marshal did not say yes. Every variant means: do not go ahead.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A policy refused the call.
    Refused {
        /// Marshal's reason, for logs and for the agent.
        reason: String,
    },
    /// A person has to approve the call first. Ask again, unchanged, after they have.
    Pending {
        /// The id to approve.
        approval_id: String,
        /// Marshal's reason.
        reason: String,
    },
    /// No usable answer: Marshal is down, slow, misconfigured or not Marshal.
    Unavailable {
        /// What went wrong. Never contains the token.
        detail: String,
    },
    /// The client could not be built: a bad address, token or certificate.
    Config(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Refused { reason } => write!(f, "refused by Marshal: {reason}"),
            Error::Pending { approval_id, .. } => write!(f, "waiting for approval {approval_id}"),
            Error::Unavailable { detail } => write!(f, "Marshal is unavailable: {detail}"),
            Error::Config(what) => write!(f, "invalid Marshal client setup: {what}"),
        }
    }
}

impl std::error::Error for Error {}

/// What stopped [`Client::guard`](crate::Client::guard).
#[derive(Debug)]
pub enum GuardError<E> {
    /// The function did **not** run.
    NotRun(Error),
    /// The function ran and returned this error.
    Tool(E),
    /// The function **ran**, but its result may not be used. Don't run it again.
    ResultWithheld(Error),
}

impl<E: fmt::Display> fmt::Display for GuardError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GuardError::NotRun(e) => write!(f, "tool not run: {e}"),
            GuardError::Tool(e) => write!(f, "{e}"),
            GuardError::ResultWithheld(e) => {
                write!(f, "the tool already ran, but its result is withheld: {e}")
            }
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for GuardError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            GuardError::NotRun(e) | GuardError::ResultWithheld(e) => Some(e),
            GuardError::Tool(e) => Some(e),
        }
    }
}
