package config

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Listen, ExternalURL, KanidmURL, AuditLog, LogLevel, CAFile, TLSCert, TLSKey      string
	AllowedPrincipals, AllowedGroups, TrustedProxyCIDRs                              []string
	SessionIdleTimeout, SessionAbsoluteTimeout, PreAuthTimeout                       time.Duration
	InsecureHTTP, InsecureSkipVerify, AuditDisabled, EnableAssistedCredentialUpdates bool
}

func env(name, fallback string) string {
	if value, ok := os.LookupEnv(name); ok {
		return value
	}
	return fallback
}
func csv(value string) []string {
	var out []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}
func boolEnv(name string) bool { value, _ := strconv.ParseBool(env(name, "false")); return value }

func Load(args []string) (Config, error) {
	c := Config{Listen: env("KANIDM_ADMIN_LISTEN", "127.0.0.1:8080"), ExternalURL: env("KANIDM_ADMIN_EXTERNAL_URL", ""), KanidmURL: env("KANIDM_ADMIN_KANIDM_URL", ""), AuditLog: env("KANIDM_ADMIN_AUDIT_LOG", "kanidm-admin-audit.jsonl"), LogLevel: env("KANIDM_ADMIN_LOG_LEVEL", "info"), CAFile: env("KANIDM_ADMIN_CA_FILE", ""), TLSCert: env("KANIDM_ADMIN_TLS_CERT", ""), TLSKey: env("KANIDM_ADMIN_TLS_KEY", ""), AllowedPrincipals: csv(env("KANIDM_ADMIN_ALLOWED_PRINCIPALS", "")), AllowedGroups: csv(env("KANIDM_ADMIN_ALLOWED_GROUPS", "")), TrustedProxyCIDRs: csv(env("KANIDM_ADMIN_TRUSTED_PROXY_CIDRS", "")), InsecureHTTP: boolEnv("KANIDM_ADMIN_INSECURE_HTTP"), InsecureSkipVerify: boolEnv("KANIDM_ADMIN_INSECURE_SKIP_VERIFY"), AuditDisabled: boolEnv("KANIDM_ADMIN_AUDIT_DISABLED"), EnableAssistedCredentialUpdates: boolEnv("KANIDM_ADMIN_ENABLE_ASSISTED_CREDENTIAL_UPDATES")}
	var err error
	if c.SessionIdleTimeout, err = time.ParseDuration(env("KANIDM_ADMIN_SESSION_IDLE_TIMEOUT", "30m")); err != nil {
		return c, fmt.Errorf("session idle timeout: %w", err)
	}
	if c.SessionAbsoluteTimeout, err = time.ParseDuration(env("KANIDM_ADMIN_SESSION_ABSOLUTE_TIMEOUT", "8h")); err != nil {
		return c, fmt.Errorf("session absolute timeout: %w", err)
	}
	if c.PreAuthTimeout, err = time.ParseDuration(env("KANIDM_ADMIN_PREAUTH_TIMEOUT", "5m")); err != nil {
		return c, fmt.Errorf("pre-auth timeout: %w", err)
	}
	fs := flag.NewFlagSet("kanidm-admin", flag.ContinueOnError)
	fs.StringVar(&c.Listen, "listen", c.Listen, "listen address")
	fs.StringVar(&c.ExternalURL, "external-url", c.ExternalURL, "public panel URL")
	fs.StringVar(&c.KanidmURL, "kanidm-url", c.KanidmURL, "Kanidm server URL")
	fs.StringVar(&c.AuditLog, "audit-log", c.AuditLog, "audit JSONL path")
	fs.StringVar(&c.LogLevel, "log-level", c.LogLevel, "debug, info, warn, or error")
	fs.StringVar(&c.CAFile, "ca-file", c.CAFile, "custom CA PEM file")
	fs.StringVar(&c.TLSCert, "tls-cert", c.TLSCert, "TLS certificate")
	fs.StringVar(&c.TLSKey, "tls-key", c.TLSKey, "TLS private key")
	fs.BoolVar(&c.InsecureHTTP, "insecure-http", c.InsecureHTTP, "allow unsafe non-loopback HTTP")
	fs.BoolVar(&c.InsecureSkipVerify, "insecure-skip-verify", c.InsecureSkipVerify, "disable Kanidm TLS verification")
	fs.BoolVar(&c.AuditDisabled, "audit-disabled", c.AuditDisabled, "disable local audit logging for development")
	fs.BoolVar(&c.EnableAssistedCredentialUpdates, "enable-assisted-credential-updates", c.EnableAssistedCredentialUpdates, "enable advanced administrator-assisted credential updates")
	principals := strings.Join(c.AllowedPrincipals, ",")
	groups := strings.Join(c.AllowedGroups, ",")
	proxies := strings.Join(c.TrustedProxyCIDRs, ",")
	idle := c.SessionIdleTimeout.String()
	absolute := c.SessionAbsoluteTimeout.String()
	preauth := c.PreAuthTimeout.String()
	fs.StringVar(&principals, "allowed-principals", principals, "comma-separated exact Kanidm principals/SPNs")
	fs.StringVar(&groups, "allowed-groups", groups, "comma-separated exact Kanidm group identifiers")
	fs.StringVar(&proxies, "trusted-proxy-cidrs", proxies, "comma-separated trusted reverse-proxy CIDRs")
	fs.StringVar(&idle, "session-idle-timeout", idle, "session idle timeout")
	fs.StringVar(&absolute, "session-absolute-timeout", absolute, "session absolute timeout")
	fs.StringVar(&preauth, "preauth-timeout", preauth, "pre-authentication timeout")
	if err := fs.Parse(args); err != nil {
		return c, err
	}
	c.AllowedPrincipals, c.AllowedGroups, c.TrustedProxyCIDRs = csv(principals), csv(groups), csv(proxies)
	if c.SessionIdleTimeout, err = time.ParseDuration(idle); err != nil {
		return c, fmt.Errorf("session idle timeout: %w", err)
	}
	if c.SessionAbsoluteTimeout, err = time.ParseDuration(absolute); err != nil {
		return c, fmt.Errorf("session absolute timeout: %w", err)
	}
	if c.PreAuthTimeout, err = time.ParseDuration(preauth); err != nil {
		return c, fmt.Errorf("pre-auth timeout: %w", err)
	}
	return c, c.Validate()
}

func (c Config) Validate() error {
	if strings.TrimSpace(c.KanidmURL) == "" {
		return errors.New("KANIDM_ADMIN_KANIDM_URL is required")
	}
	ku, err := url.Parse(c.KanidmURL)
	if err != nil || ku.Host == "" || (ku.Scheme != "https" && ku.Scheme != "http") {
		return errors.New("Kanidm URL must be an absolute http(s) URL")
	}
	if len(c.AllowedPrincipals) == 0 && len(c.AllowedGroups) == 0 {
		return errors.New("at least one allowed principal or group is required")
	}
	if c.SessionIdleTimeout <= 0 || c.SessionAbsoluteTimeout <= 0 || c.PreAuthTimeout <= 0 || c.SessionIdleTimeout > c.SessionAbsoluteTimeout {
		return errors.New("session timeouts must be positive and idle must not exceed absolute")
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("listen address: %w", err)
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	loopback := ip != nil && ip.IsLoopback()
	if !loopback {
		if c.ExternalURL == "" {
			return errors.New("external URL is required for non-loopback listening")
		}
		u, err := url.Parse(c.ExternalURL)
		if err != nil || u.Host == "" {
			return errors.New("external URL must be absolute")
		}
		if u.Scheme != "https" && !c.InsecureHTTP {
			return errors.New("non-loopback HTTP is refused; configure HTTPS or the explicit insecure override")
		}
	}
	if c.ExternalURL != "" {
		u, err := url.Parse(c.ExternalURL)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return errors.New("external URL must be an absolute http(s) URL")
		}
		if u.Path != "" && u.Path != "/" {
			return errors.New("external URL subpaths are not supported")
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return errors.New("external URL must not contain a query or fragment")
		}
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("TLS certificate and key must be configured together")
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return errors.New("log level must be debug, info, warn, or error")
	}
	for _, cidr := range c.TrustedProxyCIDRs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("trusted proxy CIDR %q: %w", cidr, err)
		}
	}
	return nil
}

func (c Config) Origin() string {
	base := c.ExternalURL
	if base == "" {
		base = "http://" + c.Listen
	}
	u, _ := url.Parse(base)
	return u.Scheme + "://" + u.Host
}
func (c Config) SecureCookie() bool { return strings.HasPrefix(c.Origin(), "https://") }
