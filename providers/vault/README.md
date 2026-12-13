# vault

```go
import "github.com/altessa-s/go-tlsutils/providers/vault"
```

Package `tlsvault` provides a HashiCorp Vault PKI engine certificate provider. Generates certificates dynamically and supports automatic renewal.

## Authentication

| Option                                                    | Use                                                                                        |
|-----------------------------------------------------------|--------------------------------------------------------------------------------------------|
| `WithStaticToken(token)`                                  | Fixed token, never renewed                                                                 |
| `WithRenewableToken(NewToken(initial, ttl, renewBefore))` | Renewable token, renewed in the background after the first issuance; `Close` stops renewal |
| `WithVc(client)`                                          | Pre-authenticated `*api.Client`; the provider does not manage its token                    |

`WithRenewableToken` returns `ErrInvalidToken` for a nil token or an empty initial token. `Close` is safe whether or not the token
ever authenticated. `GetCertificate` and `GetClientCertificate` return `ErrNilHandshakeInfo` for nil handshake info; info built outside
a live handshake (no context) is accepted and stapling runs under the default timeout.

## Subject Alternative Names

`WithSubjectAlternativeNames`, `WithIPSubjectAlternativeNames` and `WithURISubjectAlternativeNames` put DNS, IP and URI
SANs into the certificate signing request. Vault signs them when the PKI role allows them and reads the SANs from the
request (`use_csr_sans`, the default). A URI SAN carries a workload identity such as a SPIFFE ID; the role lists it in
`allowed_uri_sans`:

```go
provider, err := tlsvault.New(
	tlsvault.WithVc(client),
	tlsvault.WithRole("billing"),
	tlsvault.WithCommonName("billing.default.svc"),
	tlsvault.WithURISubjectAlternativeNames("spiffe://example.org/ns/default/sa/billing"),
)
```

`WithURISubjectAlternativeNames` returns `ErrInvalidURI` for a value that is not an absolute URI.
