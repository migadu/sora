package db

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/url"

	"github.com/migadu/sora/config"
)

// EndpointURL returns the PostgreSQL URL for one host entry of endpoint and its
// database. The user and password are escaped by net/url, so they may contain any
// character. A host entry that carries a port ("db.example.com:5433",
// "[2001:db8::1]:5433") keeps it; otherwise the endpoint's port applies, 5432 when
// unset (config.DatabaseEndpointConfig.HostPort, which [database] validation checks
// every host entry with). sslmode follows the endpoint's tls and tls_verify settings:
// verify-full checks the certificate and the host name, against tls_ca_file when set;
// require only encrypts. Callers add further parameters to the returned URL's query.
func EndpointURL(endpoint *config.DatabaseEndpointConfig, host string) (*url.URL, error) {
	hostPort, err := endpoint.HostPort(host)
	if err != nil {
		return nil, err
	}
	query := url.Values{"sslmode": {"disable"}}
	if endpoint.TLSMode {
		query.Set("sslmode", "require")
		if endpoint.VerifiesTLS() {
			query.Set("sslmode", "verify-full")
			if endpoint.TLSCAFile != "" {
				query.Set("sslrootcert", endpoint.TLSCAFile)
			}
		}
	}
	return &url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(endpoint.User, endpoint.Password),
		Host:     hostPort,
		Path:     "/" + endpoint.Name,
		RawQuery: query.Encode(),
	}, nil
}

// withTLSHint names the settings that decide whether the server's certificate is
// accepted, when err is that it was not.
func withTLSHint(err error) error {
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return fmt.Errorf("%w (set tls_ca_file to the CA that signed the server's certificate, or tls_verify = false to accept any certificate)", err)
	}
	return err
}
