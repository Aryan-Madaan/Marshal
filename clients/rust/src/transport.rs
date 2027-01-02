//! Moving bytes to the service and back. Decisions are made elsewhere.

use std::io::Read;
use std::net::IpAddr;
use std::sync::Arc;

use ureq::http::Uri;
use ureq::tls::{Certificate, PemItem, RootCerts, TlsConfig};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::time::Duration as Wait;
use ureq::unversioned::transport::Transport as Wire;
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, DefaultConnector, NextTimeout,
};

use crate::client::Options;
use crate::error::Error;

/// The most a reply may be.
pub const MAX_REPLY_BYTES: usize = 1024 * 1024;

/// The service's raw answer.
#[derive(Debug, Clone)]
pub struct Reply {
    /// HTTP status.
    pub status: u16,
    /// The body.
    pub body: Vec<u8>,
}

/// No answer arrived. The text must not contain the token.
#[derive(Debug, Clone)]
pub struct TransportError(pub String);

/// Sends one `POST` and returns what came back. It must not follow redirects,
/// and must not send a request again once it may have reached the server.
pub trait Transport: Send + Sync {
    /// `path` starts with `/v1/`; `body` is JSON.
    fn post(&self, path: &str, body: &[u8]) -> Result<Reply, TransportError>;
}

/// Refuses addresses that would leak the token or aren't addresses at all.
pub(crate) fn check_address(options: &Options) -> Result<(), Error> {
    let bad = Err(Error::Config(
        "the address must be http(s)://host[:port][/path], with no user, query or fragment",
    ));
    let base = &options.base_url;
    let Ok(uri) = base.parse::<Uri>() else {
        return bad;
    };
    let (Some(scheme), Some(authority)) = (uri.scheme_str(), uri.authority()) else {
        return bad;
    };
    let host = authority.host();
    if !matches!(scheme, "http" | "https") || host.is_empty() || authority.as_str().contains('@') {
        return bad;
    }
    if uri.query().is_some() || base.contains('#') {
        return bad;
    }
    if scheme == "http" && !options.allow_insecure_http {
        let ip = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>();
        if !(host.eq_ignore_ascii_case("localhost") || ip.is_ok_and(|ip| ip.is_loopback())) {
            return Err(Error::Config(
                "plain http:// is only for this machine; use https, or allow_insecure_http",
            ));
        }
        // A proxy would carry the token unencrypted off this machine.
        if options.proxy.is_some() {
            return Err(Error::Config("a proxy needs https, or allow_insecure_http"));
        }
    }
    Ok(())
}

/// [`Transport`] over ureq, with rustls.
pub(crate) struct HttpTransport {
    agent: ureq::Agent,
    base: String,
    token: Arc<str>,
    placeholder: String,
}

impl HttpTransport {
    pub(crate) fn new(options: &Options) -> Result<Self, Error> {
        let token = options.token.as_str();
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Error::Config(
                "the token must be printable ASCII without spaces",
            ));
        }
        let token: Arc<str> = token.into();
        let placeholder = "~".repeat(token.len());

        let roots = match &options.ca_pem {
            None => RootCerts::WebPki,
            Some(pem) => {
                let mut certificates: Vec<Certificate<'static>> = Vec::new();
                for item in ureq::tls::parse_pem(pem) {
                    match item {
                        Ok(PemItem::Certificate(certificate)) => certificates.push(certificate),
                        Ok(_) => {}
                        Err(_) => return Err(Error::Config("ca_pem is not valid PEM")),
                    }
                }
                if certificates.is_empty() {
                    return Err(Error::Config("ca_pem holds no certificate"));
                }
                RootCerts::Specific(Arc::new(certificates))
            }
        };
        let tls = TlsConfig::builder().root_certs(roots).build();
        let proxy = match &options.proxy {
            None => None,
            Some(url) => {
                Some(ureq::Proxy::new(url).map_err(|_| Error::Config("the proxy URL is invalid"))?)
            }
        };
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(options.timeout))
            .proxy(proxy)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .max_idle_connections(16)
            .max_idle_connections_per_host(16)
            .max_idle_age(std::time::Duration::from_secs(1)) // the server closes idle connections after 2
            .user_agent("marshal-rust")
            .tls_config(tls)
            .build();
        let connector = DefaultConnector::new().chain(AddToken {
            token: token.clone(),
        });
        let agent = ureq::Agent::with_parts(config, connector, LocalFirst::default());
        Ok(HttpTransport {
            agent,
            base: options.base_url.trim_end_matches('/').to_owned(),
            token,
            placeholder,
        })
    }

    /// An error's text, in case a hostile server managed to get the token into it.
    fn error(&self, error: impl std::fmt::Display) -> TransportError {
        TransportError(error.to_string().replace(&*self.token, "[token]"))
    }
}

impl Transport for HttpTransport {
    fn post(&self, path: &str, body: &[u8]) -> Result<Reply, TransportError> {
        let mut response = self
            .agent
            .post(format!("{}{path}", self.base))
            .header("authorization", format!("Bearer {}", self.placeholder))
            .content_type("application/json")
            .send(body)
            .map_err(|e| self.error(e))?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        // Only a 200 body is ever read.
        if status == 200 {
            let limit = MAX_REPLY_BYTES as u64 + 1;
            let reader = response.body_mut().as_reader();
            reader
                .take(limit)
                .read_to_end(&mut body)
                .map_err(|e| self.error(e))?;
            if body.len() > MAX_REPLY_BYTES {
                return Err(self.error("reply over 1 MiB"));
            }
        }
        Ok(Reply { status, body })
    }
}

/// ureq looks the name up on every request, and starts a thread to bound it. An
/// address on this machine needs no lookup that could hang, so no thread.
#[derive(Debug, Default)]
struct LocalFirst(DefaultResolver);

impl Resolver for LocalFirst {
    fn resolve(
        &self,
        uri: &Uri,
        config: &ureq::config::Config,
        mut timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let host = uri
            .host()
            .unwrap_or_default()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if host.eq_ignore_ascii_case("localhost") || host.parse::<IpAddr>().is_ok() {
            timeout.after = Wait::NotHappening;
        }
        self.0.resolve(uri, config, timeout)
    }
}

// ureq writes the bytes of every request to the `log` crate at trace level, headers
// included. So it is given a placeholder, and the token goes in here, after that and
// before TLS. If this ever stopped matching, the server would answer 401: no leak, no "allow".

#[derive(Debug)]
struct AddToken {
    token: Arc<str>,
}

impl<In: Wire> Connector<In> for AddToken {
    type Out = WithToken<In>;

    fn connect(
        &self,
        _: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        Ok(chained.map(|inner| WithToken {
            inner,
            token: self.token.clone(),
        }))
    }
}

struct WithToken<T> {
    inner: T,
    token: Arc<str>,
}

impl<T> std::fmt::Debug for WithToken<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WithToken")
    }
}

/// Puts the token over the placeholder, only within the head of a request: a
/// body is the caller's data, which must never receive the token.
fn add_token(output: &mut [u8], token: &[u8]) {
    const SCHEME: &[u8] = b"Bearer ";
    if !output.starts_with(b"POST ") {
        return;
    }
    let head = output
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(output.len(), |end| end + 2);
    let length = SCHEME.len() + token.len();
    let found = output[..head]
        .windows(length)
        .position(|w| w.starts_with(SCHEME) && w[SCHEME.len()..].iter().all(|&b| b == b'~'));
    if let Some(at) = found {
        output[at + SCHEME.len()..at + length].copy_from_slice(token);
    }
}

impl<T: Wire> Wire for WithToken<T> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.inner.buffers()
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        add_token(
            &mut self.inner.buffers().output()[..amount],
            self.token.as_bytes(),
        );
        self.inner.transmit_output(amount, timeout)
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.inner.await_input(timeout)
    }

    fn is_open(&mut self) -> bool {
        self.inner.is_open()
    }

    fn is_tls(&self) -> bool {
        self.inner.is_tls()
    }
}

#[cfg(test)]
mod tests {
    use super::add_token;

    #[test]
    fn the_token_goes_only_into_the_head() {
        let mut head = b"POST /v1 HTTP/1.1\r\nauthorization: Bearer ~~~\r\n\r\nBearer ~~~".to_vec();
        add_token(&mut head, b"abc");
        assert_eq!(
            head,
            b"POST /v1 HTTP/1.1\r\nauthorization: Bearer abc\r\n\r\nBearer ~~~"
        );
        let mut body = b"{\"q\":\"Bearer ~~~\"}".to_vec();
        add_token(&mut body, b"abc");
        assert_eq!(body, b"{\"q\":\"Bearer ~~~\"}");
    }
}
