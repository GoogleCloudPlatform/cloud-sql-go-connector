// Copyright 2025 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cloudsql

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"regexp"
	"strings"

	"cloud.google.com/go/cloudsqlconn/errtype"
	"cloud.google.com/go/cloudsqlconn/instance"
)

// TODO: Remove this temporary pattern once ConnectSettings.dnsNames
// includes SQL Server Enterprise Plus globalPrimaryDnsName in production.
var sqlServerGlobalPrimaryDNSPattern = regexp.MustCompile(
	`^primary\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.global\.sql-psa(?:-autopush)?\.goog$`,
)

// regionalGoogleManagedDNSPattern matches regional Google-managed Cloud SQL DNS
// names (including -autopush suffixes) and captures the project label and region.
var regionalGoogleManagedDNSPattern = regexp.MustCompile(
	`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.sql(?:-psa|-psc)?(?:-autopush)?\.goog$`,
)

// googleManagedCloudSQLDNSPattern matches Google-managed Cloud SQL DNS suffixes
// (*.sql.goog, *.sql-psa.goog, *.sql-psc.goog, *.sql-psa-autopush.goog, etc.).
// These domains must only be authorized via ConnectSettings.dnsNames/dnsName
// (never via customSubjectAlternativeNames) and must never fall back to
// Subject.CN verification when absent from ConnectSettings.
var googleManagedCloudSQLDNSPattern = regexp.MustCompile(
	`^[^.\s]+(?:\.[^.\s]+)*\.sql(?:-[a-z0-9-]+)?\.goog$`,
)

// verifyPeerCertificateFunc creates a VerifyPeerCertificate function with the
// custom ClientProtocolTLS verification logic to gracefully and securely handle deviations
// from standard ClientProtocolTLS hostname verification in existing Cloud SQL instance
// server certificates.
//
// This is the verification algorithm:
//
//  1. Verify the server cert CA, using the CA certs from the instance metadata.
//     Reject the certificate if the CA is invalid.
//
//  2. If the connector was configured with a domain name (or resolved one via
//     DNS), verify that the domain name appears in the target instance's
//     authoritative Admin API metadata (dnsNames, legacy dnsName, or
//     customSubjectAlternativeNames). Under shared CAS CA pools, unverified
//     domain names must not be accepted via SAN matching; reject immediately for
//     CAS-managed certificates, or fall back strictly to Subject.CN matching for
//     legacy per-instance internal CA certificates.
//
//  3. Check that the server cert contains a SubjectAlternativeName matching the
//     authorized domain name in the connector configuration OR the DNS Name from
//     the instance metadata.
//
//  4. If the SubjectAlternativeName does not match, and the certificate is not
//     CAS-managed (and strict SAN matching is not required), check that the
//     Subject.CN field is not empty and contains the instance name.
//
//     Reject the certificate if both the SAN check and CN checks fail.
//
// To summarize the deviations from standard ClientProtocolTLS hostname verification:
//
// Historically, Cloud SQL creates server certificates with the instance name in
// the Subject.CN field in the format "my-project:my-instance". The connector is
// expected to check that the instance name that the connector was configured to
// dial matches the server certificate Subject.CN field. Thus, the Subject.CN
// field for most Cloud SQL instances does not contain a well-formed DNS Name.
//
// The default Go ClientProtocolTLS hostname verification TLSConfig.serverName may be compared
// with the Subject.CN field if Subject.CN contains a well-formed DNS name.
// So the Cloud SQL server certs break the standard hostname verification in Go.
// See:
// - https://github.com/GoogleCloudPlatform/cloudsql-proxy/issues/194
// - https://tip.golang.org/doc/go1.11#crypto/x509
//
// Also, there are times when the instance metadata reports that an instance has
// a DNS name, but that DNS name does not yet appear in the SAN records of the
// server certificate. The client should fall back to validating the hostname
// using the instance name in the Subject.CN field.
func verifyPeerCertificateFunc(
	serverName string,
	cn instance.ConnName,
	roots *x509.CertPool,
	allowedDNSNames []string,
	isCAS bool,
	dbVersion string,
	onCNFallback func(domainName, instanceName string),
) func(certs [][]byte, chain [][]*x509.Certificate) error {
	instanceName := fmt.Sprintf("%s:%s:%s", cn.Project(), cn.Region(), cn.Name())
	notifyCNFallback := func(domainName string) {
		if onCNFallback != nil {
			onCNFallback(domainName, instanceName)
			return
		}
		slog.Warn(FormatCNFallbackWarning(domainName, instanceName))
	}
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errtype.NewDialError(
				"no certificate to verify", cn.String(), nil,
			)
		}
		// Parse the raw certificates
		certs := make([]*x509.Certificate, 0, len(rawCerts))
		var err error
		for _, certBytes := range rawCerts {
			cert, err := x509.ParseCertificate(certBytes)
			if err != nil {
				return errtype.NewDialError(
					"failed to parse X.509 certificate", cn.String(), err,
				)
			}
			certs = append(certs, cert)
		}
		serverCert := certs[0]

		// Verify the validity of the certificate chain
		_, err = serverCert.Verify(x509.VerifyOptions{
			Roots: roots,
		})
		if err != nil {
			err = &tls.CertificateVerificationError{
				UnverifiedCertificates: certs,
				Err:                    err,
			}
			return errtype.NewDialError(
				"failed to verify certificate", cn.String(), err,
			)
		}

		// When dialed via a domain name, verify that it appears in the target
		// instance's authoritative Admin API DNS names before accepting a SAN
		// match. This prevents cross-instance impersonation under shared CAS
		// CA pools (GOOGLE_MANAGED_CAS_CA / CUSTOMER_MANAGED_CAS_CA) and
		// write-endpoint CNAME DNS poisoning against legacy internal-CA
		// instances.
		requireStrictSAN := false
		effectiveServerName := serverName
		if cn.HasDomainName() {
			authorized := isAllowedDNSName(cn.DomainName(), allowedDNSNames)
			tempSQLServerException := !authorized &&
				isTemporarySQLServerGlobalPrimaryException(cn.DomainName(), dbVersion, allowedDNSNames, serverName, isCAS)
			if !authorized && !tempSQLServerException {
				if isCAS || isGoogleManagedCloudSQLDomain(cn.DomainName()) {
					return &tls.CertificateVerificationError{
						UnverifiedCertificates: certs,
						Err: fmt.Errorf(
							"domain name %q is not in authorized DNS names for instance %q",
							cn.DomainName(), cn.String(),
						),
					}
				}
				if cnErr := verifyCn(cn, serverCert); cnErr != nil {
					return &tls.CertificateVerificationError{
						UnverifiedCertificates: certs,
						Err: fmt.Errorf(
							"domain name %q is not in authorized DNS names for instance %q: %w",
							cn.DomainName(), cn.String(), cnErr,
						),
					}
				}
				notifyCNFallback(cn.DomainName())
				return nil
			}
			requireStrictSAN = tempSQLServerException
			effectiveServerName = cn.DomainName()
		}

		var serverNameErr error

		if effectiveServerName == "" {
			if isCAS {
				return &tls.CertificateVerificationError{
					UnverifiedCertificates: certs,
					Err: fmt.Errorf(
						"instance %q has no DNS name in metadata for CAS certificate verification",
						cn.String(),
					),
				}
			}
			// The instance has no DNS name.
			// Verify only the CN
			return verifyCn(cn, serverCert)
		}

		// The instance has an authoritative DNS name.
		// Check without trailing dot first.
		trimmedServerName := strings.TrimSuffix(effectiveServerName, ".")
		if trimmedServerName == "" {
			return &tls.CertificateVerificationError{
				UnverifiedCertificates: certs,
				Err:                    fmt.Errorf("server DNS name %q is invalid", effectiveServerName),
			}
		}
		serverNameErr = serverCert.VerifyHostname(trimmedServerName)

		if serverNameErr != nil {
			// If that failed, add the trailing dot and check again
			serverNameErr = serverCert.VerifyHostname(trimmedServerName + ".")
		}

		if serverNameErr != nil {
			if requireStrictSAN || isCAS {
				return &tls.CertificateVerificationError{
					UnverifiedCertificates: certs,
					Err:                    serverNameErr,
				}
			}
			// If that failed, verify the CN field.
			cnErr := verifyCn(cn, serverCert)
			if cnErr != nil {
				// If both failed, return the server hostname error.
				serverNameErr = &tls.CertificateVerificationError{
					UnverifiedCertificates: certs,
					Err:                    serverNameErr,
				}
				return serverNameErr
			}
			if cn.HasDomainName() {
				notifyCNFallback(cn.DomainName())
			}
		}

		// All checks passed
		return nil
	}
}

// FormatCNFallbackWarning returns the warning message logged when a
// DNS-configured connection falls back to Subject.CN verification because the
// server certificate could not verify the configured hostname.
func FormatCNFallbackWarning(domainName, instanceName string) string {
	return fmt.Sprintf(
		"Insecure DNS configuration for %q on Cloud SQL instance %q: "+
			"server certificate could not verify the configured hostname and fell back to Subject CN. "+
			"To secure this connection, configure a custom SAN using CUSTOMER_MANAGED_CAS_CA or "+
			"connect using an instance connection name or Google-managed DNS name.",
		domainName, instanceName,
	)
}

// NormalizeDNSName removes at most one trailing dot and lowercases name for
// case-insensitive DNS name comparison.
func NormalizeDNSName(name string) string {
	return normalizeDNSName(name)
}

// normalizeDNSName removes at most one trailing dot and lowercases name for
// case-insensitive DNS name comparison.
func normalizeDNSName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// IsAllowedDNSName reports whether name matches one of the authoritative DNS
// names returned by the Cloud SQL Admin API for the target instance.
func IsAllowedDNSName(name string, allowed []string) bool {
	return isAllowedDNSName(name, allowed)
}

// isAllowedDNSName reports whether name matches one of the authoritative DNS
// names returned by the Cloud SQL Admin API for the target instance.
func isAllowedDNSName(name string, allowed []string) bool {
	normName := normalizeDNSName(name)
	if normName == "" {
		return false
	}
	for _, a := range allowed {
		if normAllowed := normalizeDNSName(a); normAllowed != "" && normAllowed == normName {
			return true
		}
	}
	return false
}

// isTemporarySQLServerGlobalPrimaryException reports whether a configured
// domain name matches the SQL Server Enterprise Plus PSA globalPrimaryDnsName
// format for a SQL Server instance in the same project.
//
// When regional Google-managed DNS names are present in metadata, label 3 of
// domainName must match label 2 of at least one regional name. When none are
// present, the exception is rejected for CAS-managed certificates and allowed
// for legacy internal-CA instances (where strict SAN matching still applies).
//
// TODO: Remove this temporary exception once ConnectSettings.dnsNames
// includes globalPrimaryDnsName for SQL Server Enterprise Plus instances in prod.
func isTemporarySQLServerGlobalPrimaryException(
	domainName, dbVersion string,
	allowedDNSNames []string,
	serverName string,
	isCAS bool,
) bool {
	if !strings.HasPrefix(strings.ToUpper(dbVersion), "SQLSERVER") {
		return false
	}
	matches := sqlServerGlobalPrimaryDNSPattern.FindStringSubmatch(NormalizeDNSName(domainName))
	if matches == nil {
		return false
	}
	projectLabel := matches[1]

	hasRegionalDNS := false
	matchesProject := func(candidate string) bool {
		rm := regionalGoogleManagedDNSPattern.FindStringSubmatch(NormalizeDNSName(candidate))
		if rm == nil || rm[2] == "global" {
			return false
		}
		hasRegionalDNS = true
		return rm[1] == projectLabel
	}
	for _, name := range allowedDNSNames {
		if matchesProject(name) {
			return true
		}
	}
	if serverName != "" && matchesProject(serverName) {
		return true
	}
	if hasRegionalDNS {
		return false
	}
	return !isCAS
}

// isGoogleManagedCloudSQLDomain reports whether name is under a Google-managed
// Cloud SQL DNS suffix (*.sql.goog, *.sql-psa.goog, *.sql-psc.goog, etc.).
func isGoogleManagedCloudSQLDomain(name string) bool {
	normName := normalizeDNSName(name)
	if normName == "" {
		return false
	}
	return googleManagedCloudSQLDNSPattern.MatchString(normName)
}

// isCASManagedCertificate reports whether serverCAMode uses a shared CAS CA
// pool (GOOGLE_MANAGED_CAS_CA, CUSTOMER_MANAGED_CAS_CA, or any future non-legacy
// CA mode) rather than a legacy per-instance internal CA.
func isCASManagedCertificate(serverCAMode string) bool {
	return serverCAMode != "" &&
		serverCAMode != "CA_MODE_UNSPECIFIED" &&
		serverCAMode != "GOOGLE_MANAGED_INTERNAL_CA"
}

func verifyCn(cn instance.ConnName, cert *x509.Certificate) error {
	certInstanceName := fmt.Sprintf("%s:%s", cn.Project(), cn.Name())
	// Reject CN check if the certificate CN field is empty
	if cert.Subject.CommonName == "" {
		return errtype.NewDialError(
			fmt.Sprintf(
				"certificate CN was empty, expected %q",
				certInstanceName,
			),
			cn.String(),
			nil,
		)
	}

	// Verify the CN field matches the instance name
	if cert.Subject.CommonName != certInstanceName {
		return errtype.NewDialError(
			fmt.Sprintf(
				"certificate had CN %q, expected %q",
				cert.Subject.CommonName, certInstanceName,
			),
			cn.String(),
			nil,
		)
	}
	return nil
}
