use ldap3::LdapError;
use thiserror::Error;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("ldap error: {0}")]
    Ldap(#[from] LdapError),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("{0}")]
    Args(String),

    /// `--help` was requested; the message is the usage text, not a failure.
    #[error("{0}")]
    Help(String),

    #[error("worker task failed: {0}")]
    Join(#[from] tokio::task::JoinError),
}

impl Error {
    /// Whether this error indicates the LDAP connection itself is unusable.
    /// Only broken connections may trigger renewal: renewing unbinds the
    /// persistent connection under any in-flight operations.
    pub fn conn_broken(&self) -> bool {
        matches!(
            self,
            Self::Ldap(
                LdapError::Io { .. }
                    | LdapError::OpSend { .. }
                    | LdapError::ResultRecv { .. }
                    | LdapError::EndOfStream
            )
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_connection_errors() {
        let io = Error::Ldap(LdapError::Io {
            source: std::io::Error::other("connection reset"),
        });
        assert!(io.conn_broken());
        assert!(Error::Ldap(LdapError::EndOfStream).conn_broken());

        // LDAP-level and parse errors mean the connection is healthy.
        assert!(!Error::Ldap(LdapError::FilterParsing).conn_broken());
        assert!(!Error::Args("no".into()).conn_broken());
    }
}
