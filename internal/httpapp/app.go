package httpapp

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Lochnair/kanidm-admin/v2/internal/audit"
	"github.com/Lochnair/kanidm-admin/v2/internal/auth"
	"github.com/Lochnair/kanidm-admin/v2/internal/config"
	"github.com/Lochnair/kanidm-admin/v2/internal/credentialupdate"
	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/Lochnair/kanidm-admin/v2/internal/kanidm"
	"github.com/Lochnair/kanidm-admin/v2/internal/session"
	"github.com/Lochnair/kanidm-admin/v2/web"
	"github.com/Lochnair/kanidm-admin/v2/web/templates"
	"github.com/a-h/templ"
)

type contextKey string

const sessionKey contextKey = "session"
const requestIDKey contextKey = "request_id"

type App struct {
	cfg          config.Config
	client       *kanidm.Client
	auth         *auth.Service
	sessions     *session.Store
	audit        *audit.Recorder
	logger       *slog.Logger
	version      string
	limiter      *loginLimiter
	ipLimiter    *loginLimiter
	trusted      []*net.IPNet
	flows        *credentialupdate.Store
	handler      http.Handler
	cancelCtx    context.Context
	cancelStop   context.CancelFunc
	cancelQueue  chan credentialupdate.Flow
	cancelMu     sync.Mutex
	cancelClosed bool
	cancelWG     sync.WaitGroup
}

func New(cfg config.Config, client *kanidm.Client, sessions *session.Store, recorder *audit.Recorder, logger *slog.Logger, version string) (*App, error) {
	cancelCtx, cancelStop := context.WithCancel(context.Background())
	a := &App{
		cfg:        cfg,
		client:     client,
		auth:       auth.New(client),
		sessions:   sessions,
		audit:      recorder,
		logger:     logger,
		version:    version,
		limiter:    newLoginLimiter(10),
		ipLimiter:  newLoginLimiter(30),
		flows:       credentialupdate.NewStore(10*time.Minute, 30*time.Minute),
		cancelCtx:   cancelCtx,
		cancelStop:  cancelStop,
		cancelQueue: make(chan credentialupdate.Flow, flowCancelQueueSize),
	}
	sessions.SetDeleteHook(func(item session.Session) { a.enqueueSessionFlowCancel(item.ID) })
	for _, raw := range cfg.TrustedProxyCIDRs {
		_, network, _ := net.ParseCIDR(raw)
		a.trusted = append(a.trusted, network)
	}
	staticFS, err := fs.Sub(web.Static, "static")
	if err != nil {
		return nil, err
	}
	a.startFlowCancelWorkers()
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticFS))))
	mux.HandleFunc("GET /healthz", a.health)
	mux.HandleFunc("GET /login", a.loginPage)
	mux.HandleFunc("POST /login/start", a.loginStart)
	mux.HandleFunc("POST /login/mechanism", a.loginMechanism)
	mux.HandleFunc("POST /login/credential", a.loginCredential)
	protected := http.NewServeMux()
	protected.HandleFunc("GET /{$}", a.dashboard)
	protected.HandleFunc("POST /logout", a.logout)
	protected.HandleFunc("GET /reauth", a.reauthPage)
	protected.HandleFunc("POST /reauth", a.reauthenticate)
	protected.HandleFunc("GET /people", a.peopleList)
	protected.HandleFunc("GET /people/new", a.personNew)
	protected.HandleFunc("POST /people", a.personCreate)
	protected.HandleFunc("GET /people/{id}", a.personDetail)
	protected.HandleFunc("GET /people/{id}/edit", a.personEditPage)
	protected.HandleFunc("POST /people/{id}/edit", a.personEdit)
	protected.HandleFunc("POST /people/{id}/validity", a.personValidity)
	protected.HandleFunc("GET /people/{id}/delete", a.personDeletePage)
	protected.HandleFunc("POST /people/{id}/delete", a.personDelete)
	protected.HandleFunc("POST /people/{id}/ssh-keys", a.personSSHKeyAdd)
	protected.HandleFunc("POST /people/{id}/ssh-keys/{tag}/delete", a.personSSHKeyDelete)
	protected.HandleFunc("POST /people/{id}/unix", a.personUnixExtend)
	protected.HandleFunc("POST /people/{id}/unix/password", a.personUnixPasswordSet)
	protected.HandleFunc("POST /people/{id}/unix/password/delete", a.personUnixPasswordDelete)
	protected.HandleFunc("POST /people/{id}/unix/reset-gid", a.personUnixResetGID)
	protected.HandleFunc("POST /people/{id}/radius/reveal", a.personRadiusReveal)
	protected.HandleFunc("POST /people/{id}/radius/generate", a.personRadiusGenerate)
	protected.HandleFunc("POST /people/{id}/radius/delete", a.personRadiusDelete)
	protected.HandleFunc("POST /people/{id}/certificate", a.personCertificateCreate)
	protected.HandleFunc("POST /people/{id}/applications/passwords", a.personApplicationPasswordCreate)
	protected.HandleFunc("POST /people/{id}/applications/passwords/{apppwd_uuid}/delete", a.personApplicationPasswordDelete)
	protected.HandleFunc("GET /people/{id}/credentials", a.personCredentials)
	protected.HandleFunc("POST /people/{id}/credentials/softlock-reset", a.personSoftlockReset)
	protected.HandleFunc("POST /people/{id}/credentials/recovery-link", a.credentialRecoveryLink)
	protected.HandleFunc("POST /people/{id}/credentials/recovery-email", a.credentialRecoveryEmail)
	protected.HandleFunc("POST /people/{id}/credentials/update/start", a.credentialUpdateStart)
	protected.HandleFunc("GET /credential-updates/{flow}", a.credentialUpdatePage)
	protected.HandleFunc("POST /credential-updates/{flow}/password/check", a.credentialPasswordCheck)
	protected.HandleFunc("POST /credential-updates/{flow}/password", a.credentialPasswordSet)
	protected.HandleFunc("POST /credential-updates/{flow}/password/remove", a.credentialPrimaryRemove)
	protected.HandleFunc("POST /credential-updates/{flow}/totp/start", a.credentialTOTPStart)
	protected.HandleFunc("POST /credential-updates/{flow}/totp/verify", a.credentialTOTPVerify)
	protected.HandleFunc("POST /credential-updates/{flow}/totp/sha1", a.credentialTOTPSHA1)
	protected.HandleFunc("POST /credential-updates/{flow}/totp/cancel", a.credentialTOTPCancel)
	protected.HandleFunc("POST /credential-updates/{flow}/totp/remove", a.credentialTOTPRemove)
	protected.HandleFunc("POST /credential-updates/{flow}/backup-codes/generate", a.credentialBackupCodesGenerate)
	protected.HandleFunc("POST /credential-updates/{flow}/backup-codes/remove", a.credentialBackupCodesRemove)
	protected.HandleFunc("POST /credential-updates/{flow}/passkeys/start", a.credentialPasskeyStart)
	protected.HandleFunc("POST /credential-updates/{flow}/passkeys/finish", a.credentialPasskeyFinish)
	protected.HandleFunc("POST /credential-updates/{flow}/passkeys/remove", a.credentialPasskeyRemove)
	protected.HandleFunc("POST /credential-updates/{flow}/commit", a.credentialUpdateCommit)
	protected.HandleFunc("POST /credential-updates/{flow}/cancel", a.credentialUpdateCancel)
	protected.HandleFunc("GET /people/{id}/sessions", a.personSessions)
	protected.HandleFunc("POST /people/{id}/sessions/{token}/revoke", a.personSessionRevoke)
	protected.HandleFunc("GET /groups", a.groupsList)
	protected.HandleFunc("GET /groups/new", a.groupNew)
	protected.HandleFunc("POST /groups", a.groupCreate)
	protected.HandleFunc("GET /groups/{id}", a.groupDetail)
	protected.HandleFunc("GET /groups/{id}/edit", a.groupEditPage)
	protected.HandleFunc("POST /groups/{id}/edit", a.groupEdit)
	protected.HandleFunc("GET /groups/{id}/delete", a.groupDeletePage)
	protected.HandleFunc("POST /groups/{id}/delete", a.groupDelete)
	protected.HandleFunc("POST /groups/{id}/members/add", a.groupMemberAdd)
	protected.HandleFunc("POST /groups/{id}/members/remove", a.groupMemberRemove)
	protected.HandleFunc("POST /groups/{id}/members/set", a.groupMembersSet)
	protected.HandleFunc("POST /groups/{id}/members/purge", a.groupMembersPurge)
	protected.HandleFunc("POST /groups/{id}/unix", a.groupUnixExtend)
	protected.HandleFunc("POST /groups/{id}/unix/reset-gid", a.groupUnixResetGID)
	protected.HandleFunc("POST /groups/{id}/account-policy/enable", a.groupAccountPolicyEnable)
	protected.HandleFunc("POST /groups/{id}/account-policy/update", a.groupAccountPolicyUpdate)
	protected.HandleFunc("POST /groups/{id}/account-policy/reset", a.groupAccountPolicyReset)
	protected.HandleFunc("GET /oauth2", a.oauth2List)
	protected.HandleFunc("GET /oauth2/new", a.oauth2New)
	protected.HandleFunc("POST /oauth2", a.oauth2Create)
	protected.HandleFunc("GET /oauth2/{id}", a.oauth2Detail)
	protected.HandleFunc("POST /oauth2/{id}/edit", a.oauth2Edit)
	protected.HandleFunc("POST /oauth2/{id}/origins/add", a.oauth2OriginAdd)
	protected.HandleFunc("POST /oauth2/{id}/origins/remove", a.oauth2OriginRemove)
	protected.HandleFunc("POST /oauth2/{id}/scope-maps/set", a.oauth2ScopeMapSet)
	protected.HandleFunc("POST /oauth2/{id}/scope-maps/delete", a.oauth2ScopeMapDelete)
	protected.HandleFunc("POST /oauth2/{id}/supplemental-scope-maps/set", a.oauth2SupplementalScopeMapSet)
	protected.HandleFunc("POST /oauth2/{id}/supplemental-scope-maps/delete", a.oauth2SupplementalScopeMapDelete)
	protected.HandleFunc("POST /oauth2/{id}/claim-maps/set", a.oauth2ClaimMapSet)
	protected.HandleFunc("POST /oauth2/{id}/claim-maps/delete", a.oauth2ClaimMapDelete)
	protected.HandleFunc("POST /oauth2/{id}/secret", a.oauth2SecretReveal)
	protected.HandleFunc("POST /oauth2/{id}/secret/reset", a.oauth2SecretReset)
	protected.HandleFunc("POST /oauth2/{id}/pkce", a.oauth2PKCE)
	protected.HandleFunc("POST /oauth2/{id}/legacy-crypto", a.oauth2LegacyCrypto)
	protected.HandleFunc("POST /oauth2/{id}/crypto-keys/rotate", a.oauth2CryptoKeysRotate)
	protected.HandleFunc("POST /oauth2/{id}/crypto-keys/revoke", a.oauth2CryptoKeyRevoke)
	protected.HandleFunc("POST /oauth2/{id}/image", a.oauth2ImageUpload)
	protected.HandleFunc("POST /oauth2/{id}/image/delete", a.oauth2ImageDelete)
	protected.HandleFunc("GET /oauth2/{id}/delete", a.oauth2DeletePage)
	protected.HandleFunc("POST /oauth2/{id}/delete", a.oauth2Delete)
	protected.HandleFunc("GET /service-accounts", a.serviceAccountList)
	protected.HandleFunc("GET /service-accounts/new", a.serviceAccountNew)
	protected.HandleFunc("POST /service-accounts", a.serviceAccountCreate)
	protected.HandleFunc("GET /service-accounts/{id}", a.serviceAccountDetail)
	protected.HandleFunc("POST /service-accounts/{id}/edit", a.serviceAccountEdit)
	protected.HandleFunc("POST /service-accounts/{id}/validity", a.serviceAccountValidity)
	protected.HandleFunc("GET /service-accounts/{id}/delete", a.serviceAccountDeletePage)
	protected.HandleFunc("POST /service-accounts/{id}/delete", a.serviceAccountDelete)
	protected.HandleFunc("POST /service-accounts/{id}/api-tokens", a.serviceAccountTokenCreate)
	protected.HandleFunc("POST /service-accounts/{id}/api-tokens/{token}/revoke", a.serviceAccountTokenRevoke)
	protected.HandleFunc("POST /service-accounts/{id}/credential/generate", a.serviceAccountCredentialGenerate)
	protected.HandleFunc("GET /service-accounts/{id}/sessions", a.serviceAccountSessions)
	protected.HandleFunc("POST /service-accounts/{id}/sessions/{token}/revoke", a.serviceAccountSessionRevoke)
	protected.HandleFunc("POST /service-accounts/{id}/ssh-keys", a.serviceAccountSSHKeyAdd)
	protected.HandleFunc("POST /service-accounts/{id}/ssh-keys/{tag}/delete", a.serviceAccountSSHKeyDelete)
	protected.HandleFunc("POST /service-accounts/{id}/unix", a.serviceAccountUnixExtend)
	protected.HandleFunc("POST /service-accounts/{id}/unix/reset-gid", a.serviceAccountUnixResetGID)
	protected.HandleFunc("GET /recycle-bin", a.recycleBinList)
	protected.HandleFunc("GET /recycle-bin/{id}", a.recycleBinDetail)
	protected.HandleFunc("POST /recycle-bin/{id}/revive", a.recycleBinRevive)
	protected.HandleFunc("GET /system", a.systemIndex)
	protected.HandleFunc("GET /system/domain", a.systemDomain)
	protected.HandleFunc("POST /system/domain/displayname", a.systemDomainDisplayName)
	protected.HandleFunc("POST /system/domain/ldap-basedn", a.systemDomainLDAPBaseDN)
	protected.HandleFunc("POST /system/domain/ldap-queryable-attrs", a.systemDomainLDAPQueryableAttrs)
	protected.HandleFunc("POST /system/domain/ldap-unix-pw-bind", a.systemDomainLDAPAllowUnixPWBind)
	protected.HandleFunc("POST /system/domain/account-recovery", a.systemDomainAllowAccountRecovery)
	protected.HandleFunc("POST /system/domain/easter-eggs", a.systemDomainAllowEasterEggs)
	protected.HandleFunc("POST /system/domain/image", a.systemDomainImageUpload)
	protected.HandleFunc("POST /system/domain/image/delete", a.systemDomainImageDelete)
	protected.HandleFunc("POST /system/domain/keys/revoke", a.systemDomainKeyRevoke)
	protected.HandleFunc("GET /system/security", a.systemSecurity)
	protected.HandleFunc("POST /system/security/badlist/upload", a.systemBadlistUpload)
	protected.HandleFunc("POST /system/security/denied-names/append", a.systemDeniedNamesAppend)
	protected.HandleFunc("POST /system/security/denied-names/remove", a.systemDeniedNamesRemove)
	protected.HandleFunc("GET /system/features", a.systemFeatures)
	protected.HandleFunc("POST /system/features/{id}/toggle", a.systemFeatureToggle)
	protected.HandleFunc("GET /system/messages", a.systemMessages)
	protected.HandleFunc("POST /system/messages/send-test", a.systemMessageSendTest)
	protected.HandleFunc("GET /system/messages/{id}", a.systemMessageDetail)
	protected.HandleFunc("POST /system/messages/{id}/sent", a.systemMessageMarkSent)
	protected.HandleFunc("POST /system/messages/{id}/resend", a.systemMessageResend)
	protected.HandleFunc("GET /system/applications", a.systemApplications)
	protected.HandleFunc("POST /system/applications", a.systemApplicationCreate)
	protected.HandleFunc("GET /system/applications/{id}", a.systemApplicationDetail)
	protected.HandleFunc("POST /system/applications/{id}/delete", a.systemApplicationDelete)
	protected.HandleFunc("GET /system/sync", a.systemSyncAccounts)
	protected.HandleFunc("POST /system/sync", a.systemSyncAccountCreate)
	protected.HandleFunc("GET /system/sync/{id}", a.systemSyncAccountDetail)
	protected.HandleFunc("POST /system/sync/{id}/token/generate", a.systemSyncAccountTokenGenerate)
	protected.HandleFunc("POST /system/sync/{id}/token/destroy", a.systemSyncAccountTokenDestroy)
	protected.HandleFunc("POST /system/sync/{id}/credential-portal", a.systemSyncAccountCredentialPortal)
	protected.HandleFunc("POST /system/sync/{id}/yield-attributes", a.systemSyncAccountYieldAttributes)
	protected.HandleFunc("POST /system/sync/{id}/force-refresh", a.systemSyncAccountForceRefresh)
	protected.HandleFunc("POST /system/sync/{id}/finalise", a.systemSyncAccountFinalise)
	protected.HandleFunc("POST /system/sync/{id}/terminate", a.systemSyncAccountTerminate)
	protected.HandleFunc("GET /system/graph", a.systemGraph)
	protected.HandleFunc("GET /system/identify-user", a.systemIdentifyUser)
	protected.HandleFunc("POST /system/identify-user", a.systemIdentifyUserSubmit)
	mux.Handle("/", a.requireSession(protected))
	a.handler = a.securityHeaders(a.requestIDs(a.originGuard(a.bodyLimit(mux))))
	return a, nil
}
func (a *App) Handler() http.Handler { return a.handler }

func requestID() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "unavailable"
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
func (a *App) requestIDs(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := requestID()
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestIDKey, id)))
	})
}
func (a *App) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		if strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "public, max-age=3600")
		} else {
			h.Set("Cache-Control", "no-store")
		}
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), publickey-credentials-create=(self)")
		if a.cfg.SecureCookie() {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}
func (a *App) originGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			origin := r.Header.Get("Origin")
			expected := a.cfg.Origin()
			if origin != expected && !a.loopbackOriginCompatible(r, origin, expected) {
				a.logger.Warn("request origin validation failed", "request_id", rid(r), "method", r.Method, "path", r.URL.Path, "origin", origin, "expected_origin", expected, "host", r.Host, "sec_fetch_site", r.Header.Get("Sec-Fetch-Site"))
				a.errorText(w, http.StatusForbidden, "Request origin validation failed")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
func (a *App) loopbackOriginCompatible(r *http.Request, origin, expected string) bool {
	if origin != "" && origin != "null" || r.Header.Get("Sec-Fetch-Site") != "same-origin" || a.isTrustedProxy(r) {
		return false
	}
	listenHost, _, err := net.SplitHostPort(a.cfg.Listen)
	if err != nil {
		return false
	}
	listenIP := net.ParseIP(listenHost)
	if listenIP == nil || !listenIP.IsLoopback() {
		return false
	}
	effective, err := url.Parse(expected)
	if err != nil || effective.Scheme != "http" {
		return false
	}
	switch effective.Hostname() {
	case "127.0.0.1", "::1", "localhost":
		requestHost, requestPort, ok := httpHostPort(r.Host, "80")
		expectedPort := effective.Port()
		if expectedPort == "" {
			expectedPort = "80"
		}
		return ok && requestHost == effective.Hostname() && requestPort == expectedPort
	default:
		return false
	}
}
func httpHostPort(authority, defaultPort string) (string, string, bool) {
	host, port, err := net.SplitHostPort(authority)
	if err == nil {
		return host, port, true
	}
	if strings.HasPrefix(authority, "[") && strings.HasSuffix(authority, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(authority, "["), "]")
	} else if strings.Contains(authority, ":") {
		return "", "", false
	} else {
		host = authority
	}
	return host, defaultPort, host != ""
}
func (a *App) bodyLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		}
		next.ServeHTTP(w, r)
	})
}

func (a *App) cookieName(base string) string {
	if a.cfg.SecureCookie() {
		return "__Host-" + base
	}
	return base
}
func csrfValid(got, want string) bool {
	return got != "" && want != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func (a *App) sessionFrom(r *http.Request) (session.Session, bool) {
	c, err := r.Cookie(a.cookieName(session.CookieName))
	if err != nil {
		return session.Session{}, false
	}
	return a.sessions.Get(c.Value)
}
func (a *App) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		item, ok := a.sessionFrom(r)
		if !ok {
			a.clearCookie(w, session.CookieName)
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
				if err := r.ParseMultipartForm(1 << 20); err != nil {
					var maxErr *http.MaxBytesError
					if errors.As(err, &maxErr) {
						a.errorText(w, http.StatusRequestEntityTooLarge, "Request body too large")
						return
					}
					a.errorText(w, http.StatusForbidden, "CSRF validation failed")
					return
				}
				if !csrfValid(r.FormValue("csrf"), item.CSRF) {
					a.errorText(w, http.StatusForbidden, "CSRF validation failed")
					return
				}
			} else if err := r.ParseForm(); err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					a.errorText(w, http.StatusRequestEntityTooLarge, "Request body too large")
					return
				}
				a.errorText(w, http.StatusForbidden, "CSRF validation failed")
				return
			} else if !csrfValid(r.Form.Get("csrf"), item.CSRF) {
				a.errorText(w, http.StatusForbidden, "CSRF validation failed")
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionKey, item)))
	})
}
func current(r *http.Request) session.Session { return r.Context().Value(sessionKey).(session.Session) }
func rid(r *http.Request) string              { value, _ := r.Context().Value(requestIDKey).(string); return value }

func (a *App) setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: a.cookieName(name), Value: value, Path: "/", HttpOnly: true, Secure: a.cfg.SecureCookie(), SameSite: http.SameSiteStrictMode, MaxAge: maxAge})
}
func (a *App) clearCookie(w http.ResponseWriter, name string) { a.setCookie(w, name, "", -1) }
func (a *App) render(w http.ResponseWriter, r *http.Request, status int, component templ.Component) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := component.Render(r.Context(), w); err != nil {
		a.logger.Error("template render failed", "request_id", rid(r), "error", err)
	}
}
func (a *App) errorText(w http.ResponseWriter, status int, message string) {
	http.Error(w, message, status)
}
func (a *App) layout(r *http.Request, title, active string) templates.LayoutData {
	item, ok := a.sessionFrom(r)
	var pointer *session.Session
	if ok {
		pointer = &item
	}
	return templates.LayoutData{Title: title, Active: active, Session: pointer, Version: a.version}
}
func safeError(err error) string {
	var api *kanidm.APIError
	if errors.As(err, &api) {
		return api.SafeMessage
	}
	if errors.Is(err, audit.ErrUnavailable) {
		return "The audit log is unavailable. Mutations are disabled until it is writable."
	}
	return "An internal error occurred."
}

func (a *App) health(w http.ResponseWriter, r *http.Request) {
	ok, err := a.client.Status(r.Context())
	if err != nil || !ok {
		a.errorText(w, http.StatusServiceUnavailable, "unhealthy")
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprintln(w, "ok")
}

func (a *App) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.sessionFrom(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if existing, ok := a.preAuth(r); ok {
		a.sessions.DeletePreAuth(existing.ID)
	}
	pre, err := a.sessions.NewPreAuth(auth.Flow{})
	if err != nil {
		a.errorText(w, http.StatusInternalServerError, "Authentication could not be initialized.")
		return
	}
	a.setCookie(w, session.PreAuthCookieName, pre.ID, int(a.cfg.PreAuthTimeout.Seconds()))
	data := templates.LoginData{LayoutData: templates.LayoutData{Title: "Sign in", Error: r.URL.Query().Get("error")}, Step: "username", CSRF: pre.CSRF}
	a.render(w, r, http.StatusOK, templates.Login(data))
}
func (a *App) loginStart(w http.ResponseWriter, r *http.Request) {
	pre, ok := a.validPreAuthCSRF(r)
	if !ok {
		a.loginFailureStatus(w, r, "Authentication session expired or request validation failed. Start again.", http.StatusForbidden)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	if username == "" || len(username) > 256 {
		a.loginFailure(w, r, "Enter a username.")
		return
	}
	ip := a.clientIP(r)
	if !a.ipLimiter.Allow(ip) || !a.limiter.Allow(ip+"|"+strings.ToLower(username)) {
		a.loginFailure(w, r, "Authentication could not be completed. Try again later.")
		return
	}
	flow, err := a.auth.Init(r.Context(), username)
	if err != nil {
		a.logger.Warn("authentication initialization failed", "request_id", rid(r), "remote_ip", a.clientIP(r), "error", safeError(err))
		a.loginFailure(w, r, loginError(err))
		return
	}
	pre.Flow = flow
	a.sessions.PutPreAuth(pre)
	a.setCookie(w, session.PreAuthCookieName, pre.ID, int(a.cfg.PreAuthTimeout.Seconds()))
	if len(flow.Mechanisms) == 1 {
		a.beginAndRender(w, r, pre, flow.Mechanisms[0])
		return
	}
	data := templates.LoginData{LayoutData: templates.LayoutData{Title: "Choose authentication"}, Step: "mechanism", PreAuthID: pre.ID, CSRF: pre.CSRF, Username: flow.Username, Mechanisms: flow.Mechanisms}
	a.render(w, r, http.StatusOK, templates.Login(data))
}
func (a *App) loginMechanism(w http.ResponseWriter, r *http.Request) {
	pre, ok := a.validPreAuthCSRF(r)
	if !ok {
		a.loginFailureStatus(w, r, "Authentication session expired or request validation failed. Start again.", http.StatusForbidden)
		return
	}
	a.beginAndRender(w, r, pre, r.FormValue("mechanism"))
}
func (a *App) beginAndRender(w http.ResponseWriter, r *http.Request, pre session.PreAuth, mechanism string) {
	flow, err := a.auth.Begin(r.Context(), pre.Flow, mechanism)
	if err != nil {
		a.sessions.DeletePreAuth(pre.ID)
		a.clearCookie(w, session.PreAuthCookieName)
		a.loginFailure(w, r, loginError(err))
		return
	}
	pre.Flow = flow
	a.sessions.PutPreAuth(pre)
	data := templates.LoginData{LayoutData: templates.LayoutData{Title: "Authentication challenge"}, Step: "credential", PreAuthID: pre.ID, CSRF: pre.CSRF, Username: flow.Username, Challenge: flow.Challenge}
	a.render(w, r, http.StatusOK, templates.Login(data))
}
func (a *App) loginCredential(w http.ResponseWriter, r *http.Request) {
	pre, ok := a.validPreAuthCSRF(r)
	if !ok {
		a.loginFailureStatus(w, r, "Authentication session expired or request validation failed. Start again.", http.StatusForbidden)
		return
	}
	result, err := a.auth.Credential(r.Context(), pre.Flow, r.FormValue("credential"))
	if err != nil {
		a.sessions.DeletePreAuth(pre.ID)
		a.clearCookie(w, session.PreAuthCookieName)
		a.logger.Warn("authentication failed", "request_id", rid(r), "remote_ip", a.clientIP(r))
		a.loginFailure(w, r, loginError(err))
		return
	}
	if result.Token == "" {
		pre.Flow = result.Flow
		a.sessions.PutPreAuth(pre)
		data := templates.LoginData{LayoutData: templates.LayoutData{Title: "Authentication challenge"}, Step: "credential", PreAuthID: pre.ID, CSRF: pre.CSRF, Username: pre.Flow.Username, Challenge: pre.Flow.Challenge}
		a.render(w, r, http.StatusOK, templates.Login(data))
		return
	}
	if err := a.client.ValidateToken(r.Context(), result.Token); err != nil {
		a.loginFailure(w, r, "Authentication could not be validated.")
		return
	}
	identity, err := a.client.Self(r.Context(), result.Token)
	if err != nil {
		_ = a.client.Logout(r.Context(), result.Token)
		a.loginFailure(w, r, "Authenticated identity could not be retrieved.")
		return
	}
	if !auth.Admit(identity, a.cfg.AllowedPrincipals, a.cfg.AllowedGroups) {
		_ = a.client.Logout(r.Context(), result.Token)
		a.logger.Warn("panel admission denied", "request_id", rid(r), "operator_uuid", identity.UUID, "operator_spn", identity.SPN)
		a.sessions.DeletePreAuth(pre.ID)
		a.clearCookie(w, session.PreAuthCookieName)
		a.loginFailure(w, r, "Your account is not allowed to access this panel.")
		return
	}
	principal := identity.SPN
	if principal == "" {
		principal = identity.Name
	}
	item, err := a.sessions.NewSession(result.Token, identity.UUID, principal, identity.DisplayName)
	if err != nil {
		_ = a.client.Logout(r.Context(), result.Token)
		a.loginFailure(w, r, "Authentication could not be completed.")
		return
	}
	a.sessions.MarkRecentAuth(item.ID)
	a.sessions.DeletePreAuth(pre.ID)
	a.clearCookie(w, session.PreAuthCookieName)
	a.setCookie(w, session.CookieName, item.ID, int(a.cfg.SessionAbsoluteTimeout.Seconds()))
	a.logger.Info("authentication succeeded", "request_id", rid(r), "operator_uuid", identity.UUID, "operator_spn", principal)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
func (a *App) preAuth(r *http.Request) (session.PreAuth, bool) {
	c, err := r.Cookie(a.cookieName(session.PreAuthCookieName))
	if err != nil {
		return session.PreAuth{}, false
	}
	return a.sessions.GetPreAuth(c.Value)
}
func (a *App) validPreAuthCSRF(r *http.Request) (session.PreAuth, bool) {
	pre, ok := a.preAuth(r)
	if !ok || !csrfValid(r.FormValue("csrf"), pre.CSRF) {
		return session.PreAuth{}, false
	}
	return pre, true
}
func (a *App) loginFailure(w http.ResponseWriter, r *http.Request, message string) {
	a.loginFailureStatus(w, r, message, http.StatusUnauthorized)
}
func (a *App) loginFailureStatus(w http.ResponseWriter, r *http.Request, message string, status int) {
	if existing, ok := a.preAuth(r); ok {
		a.sessions.DeletePreAuth(existing.ID)
	}
	pre, err := a.sessions.NewPreAuth(auth.Flow{})
	if err != nil {
		a.errorText(w, http.StatusInternalServerError, "Authentication could not be initialized.")
		return
	}
	a.setCookie(w, session.PreAuthCookieName, pre.ID, int(a.cfg.PreAuthTimeout.Seconds()))
	data := templates.LoginData{LayoutData: templates.LayoutData{Title: "Sign in", Error: message}, Step: "username", CSRF: pre.CSRF}
	a.render(w, r, status, templates.Login(data))
}
func loginError(err error) string {
	if errors.Is(err, auth.ErrUnsupported) {
		return "This account only offers authentication methods unsupported in Phase 1."
	}
	return "Authentication failed. Check your credentials and try again."
}

func (a *App) dashboard(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	healthy, _ := a.client.Status(r.Context())
	people, perr := a.client.ListPeople(r.Context(), item.Token)
	groups, gerr := a.client.ListGroups(r.Context(), item.Token)
	data := templates.DashboardData{LayoutData: a.layout(r, "Dashboard", "dashboard"), KanidmURL: a.cfg.KanidmURL, Healthy: healthy, PeopleCount: len(people), GroupCount: len(groups), SessionExpiry: item.AbsoluteExpiry}
	if perr != nil || gerr != nil {
		data.Error = "Some dashboard counts could not be loaded because Kanidm denied access or is unavailable."
	}
	a.render(w, r, http.StatusOK, templates.Dashboard(data))
}
func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	a.cancelFlowsForSession(item.ID)
	remoteErr := a.client.Logout(r.Context(), item.Token)
	a.sessions.Delete(item.ID)
	a.clearCookie(w, session.CookieName)
	result, category := "success", "ok"
	if remoteErr != nil {
		result, category = "failure", categoryOf(remoteErr)
	}
	_ = a.audit.Record(a.event(r, item, "session.logout", "session", item.UserUUID, result, category, nil))
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (a *App) peopleList(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	people, err := a.client.ListPeople(r.Context(), item.Token)
	if err != nil {
		a.renderError(w, r, "People", "people", err)
		return
	}
	q, sortBy := r.URL.Query().Get("q"), r.URL.Query().Get("sort")
	people = domain.FilterPeople(people, q, sortBy)
	if r.Header.Get("HX-Request") == "true" {
		a.render(w, r, http.StatusOK, templates.PeopleTable(people))
		return
	}
	data := templates.PeopleData{LayoutData: a.layout(r, "People", "people"), People: people, Query: q, Sort: sortBy}
	a.render(w, r, http.StatusOK, templates.People(data))
}
func (a *App) personNew(w http.ResponseWriter, r *http.Request) {
	data := a.layout(r, "Create person", "people")
	a.render(w, r, http.StatusOK, templates.PersonForm(data, nil))
}

var safeName = regexp.MustCompile(`^[a-z0-9_.-]+$`)

func (a *App) personCreate(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	input := domain.CreatePersonInput{Name: strings.TrimSpace(r.FormValue("name")), DisplayName: strings.TrimSpace(r.FormValue("displayname"))}
	if !safeName.MatchString(input.Name) || input.DisplayName == "" {
		a.mutationError(w, r, "Create person", "people", validationError(), "Name must use lowercase letters, numbers, dot, underscore or hyphen; display name is required.")
		return
	}
	legalName := strings.TrimSpace(r.FormValue("legalname"))
	emails, err := domain.ParseEmails(r.FormValue("emails"))
	if err != nil {
		a.mutationError(w, r, "Create person", "people", validationError(), err.Error())
		return
	}
	err = a.mutate(r, item, "person.create", "person", input.Name, nil, func() error {
		if err := a.client.CreatePerson(r.Context(), item.Token, input); err != nil {
			return err
		}
		if legalName == "" && len(emails) == 0 {
			return nil
		}
		var patch domain.UpdatePersonInput
		if legalName != "" {
			patch.LegalName = &legalName
		}
		if len(emails) > 0 {
			patch.Emails = &emails
		}
		return a.client.UpdatePerson(r.Context(), item.Token, input.Name, patch)
	})
	if err != nil {
		a.mutationError(w, r, "Create person", "people", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/people/"+url.PathEscape(input.Name)+"?flash=Person+created", http.StatusSeeOther)
}
func (a *App) loadPerson(r *http.Request) (*domain.Person, error) {
	return a.client.GetPerson(r.Context(), current(r).Token, r.PathValue("id"))
}
func (a *App) personDetail(w http.ResponseWriter, r *http.Request) {
	person, err := a.loadPerson(r)
	if err != nil || person == nil {
		a.renderError(w, r, "Person", "people", notFound(err))
		return
	}
	token := current(r).Token
	keys, _ := a.client.ListPersonSSHKeys(r.Context(), token, person.Name)
	unix, _ := domain.UnixAccountFromAttrs(person.Attrs)
	certs, certErr := a.client.GetPersonCertificates(r.Context(), token, person.Name)
	appPasswords, appPasswordsErr := a.client.ListPersonApplicationPasswords(r.Context(), token, person.Name)
	apps, _ := a.client.ListScimApplications(r.Context(), token)
	data := templates.PersonData{
		LayoutData:              a.layout(r, person.DisplayName, "people"),
		Person:                  *person,
		SSHKeys:                 keys,
		Unix:                    unix,
		Certificates:            certs,
		CertificatesUnavailable: certErr != nil,
		AppPasswords:            appPasswords,
		AppPasswordsUnavailable: appPasswordsErr != nil,
		Applications:            apps,
	}
	data.Flash = r.URL.Query().Get("flash")
	a.render(w, r, http.StatusOK, templates.PersonDetail(data))
}
func (a *App) personEditPage(w http.ResponseWriter, r *http.Request) {
	person, err := a.loadPerson(r)
	if err != nil || person == nil {
		a.renderError(w, r, "Person", "people", notFound(err))
		return
	}
	data := a.layout(r, "Edit "+person.Name, "people")
	a.render(w, r, http.StatusOK, templates.PersonForm(data, person))
}
func (a *App) personEdit(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	id := r.PathValue("id")
	displayName := strings.TrimSpace(r.FormValue("displayname"))
	if displayName == "" {
		a.mutationError(w, r, "Edit person", "people", validationError(), "Display name is required.")
		return
	}
	input := domain.UpdatePersonInput{DisplayName: displayName}
	attrs := []string{"displayname"}
	nextID := id
	if r.Form.Has("name") {
		name := strings.TrimSpace(r.FormValue("name"))
		if !safeName.MatchString(name) {
			a.mutationError(w, r, "Edit person", "people", validationError(), "Name must use lowercase letters, numbers, dot, underscore or hyphen.")
			return
		}
		if name != id {
			input.Name = name
			nextID = name
			attrs = append([]string{"name"}, attrs...)
		}
	}
	if r.Form.Has("legalname") {
		legalName := strings.TrimSpace(r.FormValue("legalname"))
		input.LegalName = &legalName
		attrs = append(attrs, "legalname")
	}
	if r.Form.Has("emails") {
		emails, err := domain.ParseEmails(r.FormValue("emails"))
		if err != nil {
			a.mutationError(w, r, "Edit person", "people", validationError(), err.Error())
			return
		}
		input.Emails = &emails
		attrs = append(attrs, "mail")
	}
	err := a.mutate(r, item, "person.update", "person", id, map[string]string{"attributes": strings.Join(attrs, ",")}, func() error {
		return a.client.UpdatePerson(r.Context(), item.Token, id, input)
	})
	if err != nil {
		a.mutationError(w, r, "Edit person", "people", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/people/"+url.PathEscape(nextID)+"?flash=Person+updated", http.StatusSeeOther)
}

const kanidmEpochTimestamp = "1970-01-01T00:00:00Z"

type accountValidityOps struct {
	title, active, targetType, actionName, backURL string
	currentValidFrom, currentExpireAt              string
	setValidFrom                                   func(string) error
	clearValidFrom                                 func() error
	setExpireAt                                    func(string) error
	clearExpireAt                                  func() error
}

func (a *App) updateAccountValidity(w http.ResponseWriter, r *http.Request, id string, ops accountValidityOps) {
	item := current(r)
	action := strings.TrimSpace(r.FormValue("action"))
	if action == "" {
		action = "save"
	}
	switch action {
	case "lock":
		err := a.mutate(r, item, ops.actionName, ops.targetType, id, map[string]string{"mode": "lock", "account_expire": kanidmEpochTimestamp}, func() error {
			return ops.setExpireAt(kanidmEpochTimestamp)
		})
		if err != nil {
			a.mutationError(w, r, ops.title, ops.active, err, safeError(err))
			return
		}
		http.Redirect(w, r, ops.backURL+"?flash=Account+locked+immediately", http.StatusSeeOther)
	case "clear_expire":
		err := a.mutate(r, item, ops.actionName, ops.targetType, id, map[string]string{"attributes": "account_expire", "mode": "clear"}, ops.clearExpireAt)
		if err != nil {
			a.mutationError(w, r, ops.title, ops.active, err, safeError(err))
			return
		}
		http.Redirect(w, r, ops.backURL+"?flash=Account+expiry+cleared", http.StatusSeeOther)
	case "clear_valid_from":
		err := a.mutate(r, item, ops.actionName, ops.targetType, id, map[string]string{"attributes": "account_valid_from", "mode": "clear"}, ops.clearValidFrom)
		if err != nil {
			a.mutationError(w, r, ops.title, ops.active, err, safeError(err))
			return
		}
		http.Redirect(w, r, ops.backURL+"?flash=Account+valid-from+cleared", http.StatusSeeOther)
	case "save":
		rawValidFrom := strings.TrimSpace(r.FormValue("valid_from"))
		rawExpireAt := strings.TrimSpace(r.FormValue("expire_at"))
		var validFromTime, expireAtTime time.Time
		var normalizedValidFrom, normalizedExpireAt string
		var err error
		if rawValidFrom != "" {
			validFromTime, err = domain.ParseRFC3339Timestamp(rawValidFrom)
			if err != nil {
				a.mutationError(w, r, ops.title, ops.active, validationError(), "Valid from: "+err.Error())
				return
			}
			normalizedValidFrom = validFromTime.Format(time.RFC3339)
		}
		if rawExpireAt != "" {
			expireAtTime, err = domain.ParseRFC3339Timestamp(rawExpireAt)
			if err != nil {
				a.mutationError(w, r, ops.title, ops.active, validationError(), "Expires at: "+err.Error())
				return
			}
			normalizedExpireAt = expireAtTime.Format(time.RFC3339)
		}
		if rawValidFrom != "" && rawExpireAt != "" && expireAtTime.Unix() != 0 && !expireAtTime.After(validFromTime) {
			a.mutationError(w, r, ops.title, ops.active, validationError(), "Expires at must be after valid from.")
			return
		}
		changedAttrs := []string{}
		steps := []func() error{}
		if normalizedValidFrom != ops.currentValidFrom {
			changedAttrs = append(changedAttrs, "account_valid_from")
			if normalizedValidFrom == "" {
				steps = append(steps, ops.clearValidFrom)
			} else {
				v := normalizedValidFrom
				steps = append(steps, func() error { return ops.setValidFrom(v) })
			}
		}
		if normalizedExpireAt != ops.currentExpireAt {
			changedAttrs = append(changedAttrs, "account_expire")
			if normalizedExpireAt == "" {
				steps = append(steps, ops.clearExpireAt)
			} else {
				v := normalizedExpireAt
				steps = append(steps, func() error { return ops.setExpireAt(v) })
			}
		}
		if len(steps) == 0 {
			http.Redirect(w, r, ops.backURL+"?flash=No+changes+to+save", http.StatusSeeOther)
			return
		}
		err = a.mutate(r, item, ops.actionName, ops.targetType, id, map[string]string{"attributes": strings.Join(changedAttrs, ",")}, func() error {
			for _, step := range steps {
				if err := step(); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			a.mutationError(w, r, ops.title, ops.active, err, safeError(err))
			return
		}
		http.Redirect(w, r, ops.backURL+"?flash=Account+validity+updated", http.StatusSeeOther)
	default:
		a.mutationError(w, r, ops.title, ops.active, validationError(), "Unsupported validity action.")
	}
}

func (a *App) personValidity(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	backURL := "/people/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	person, err := a.loadPerson(r)
	if err != nil || person == nil {
		a.renderError(w, r, "Person", "people", notFound(err))
		return
	}
	item := current(r)
	a.updateAccountValidity(w, r, id, accountValidityOps{
		title:            "Account validity",
		active:           "people",
		targetType:       "person",
		actionName:       "person.validity.update",
		backURL:          backURL,
		currentValidFrom: person.ValidFrom,
		currentExpireAt:  person.ExpireAt,
		setValidFrom:     func(v string) error { return a.client.SetPersonValidFrom(r.Context(), item.Token, id, v) },
		clearValidFrom:   func() error { return a.client.ClearPersonValidFrom(r.Context(), item.Token, id) },
		setExpireAt:      func(v string) error { return a.client.SetPersonExpireAt(r.Context(), item.Token, id, v) },
		clearExpireAt:    func() error { return a.client.ClearPersonExpireAt(r.Context(), item.Token, id) },
	})
}
func (a *App) personDeletePage(w http.ResponseWriter, r *http.Request) {
	person, err := a.loadPerson(r)
	if err != nil || person == nil {
		a.renderError(w, r, "Person", "people", notFound(err))
		return
	}
	data := templates.PersonData{LayoutData: a.layout(r, "Delete "+person.Name, "people"), Person: *person}
	a.render(w, r, http.StatusOK, templates.DeletePerson(data))
}
func (a *App) personDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !a.requireRecent(w, r, "/people/"+url.PathEscape(id)+"/delete") {
		return
	}
	item := current(r)
	if r.FormValue("confirmation") != id {
		person, _ := a.loadPerson(r)
		if person == nil {
			a.renderError(w, r, "Person", "people", notFound(nil))
			return
		}
		data := templates.PersonData{LayoutData: a.layout(r, "Delete "+id, "people"), Person: *person}
		data.Error = "Confirmation did not match the person's name."
		a.render(w, r, http.StatusBadRequest, templates.DeletePerson(data))
		return
	}
	err := a.mutate(r, item, "person.delete", "person", id, map[string]string{"behavior": "Kanidm recycle bin"}, func() error { return a.client.DeletePerson(r.Context(), item.Token, id) })
	if err != nil {
		a.mutationError(w, r, "Delete person", "people", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/people?flash=Person+deleted", http.StatusSeeOther)
}

func (a *App) groupsList(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	groups, err := a.client.ListGroups(r.Context(), item.Token)
	if err != nil {
		a.renderError(w, r, "Groups", "groups", err)
		return
	}
	q, sortBy := r.URL.Query().Get("q"), r.URL.Query().Get("sort")
	groups = domain.FilterGroups(groups, q, sortBy)
	if r.Header.Get("HX-Request") == "true" {
		a.render(w, r, http.StatusOK, templates.GroupsTable(groups))
		return
	}
	data := templates.GroupsData{LayoutData: a.layout(r, "Groups", "groups"), Groups: groups, Query: q, Sort: sortBy}
	data.Flash = r.URL.Query().Get("flash")
	a.render(w, r, http.StatusOK, templates.Groups(data))
}
func (a *App) groupNew(w http.ResponseWriter, r *http.Request) {
	a.render(w, r, http.StatusOK, templates.GroupForm(a.layout(r, "Create group", "groups")))
}
func (a *App) groupCreate(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	name := strings.TrimSpace(r.FormValue("name"))
	if !safeName.MatchString(name) {
		a.mutationError(w, r, "Create group", "groups", validationError(), "Name must use lowercase letters, numbers, dot, underscore or hyphen.")
		return
	}
	err := a.mutate(r, item, "group.create", "group", name, nil, func() error {
		return a.client.CreateGroup(r.Context(), item.Token, domain.CreateGroupInput{Name: name})
	})
	if err != nil {
		a.mutationError(w, r, "Create group", "groups", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/groups/"+url.PathEscape(name)+"?flash=Group+created", http.StatusSeeOther)
}
func (a *App) groupDetail(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	group, err := a.client.GetGroup(r.Context(), item.Token, r.PathValue("id"))
	if err != nil || group == nil {
		a.renderError(w, r, "Group", "groups", notFound(err))
		return
	}
	people, _ := a.client.ListPeople(r.Context(), item.Token)
	unix, _ := domain.UnixGroupFromAttrs(group.Attrs)
	policy, _ := domain.GroupAccountPolicyFromAttrs(group.Attrs)
	data := templates.GroupData{LayoutData: a.layout(r, group.Name, "groups"), Group: *group, Candidates: people, Unix: unix, AccountPolicy: policy}
	data.Flash = r.URL.Query().Get("flash")
	a.render(w, r, http.StatusOK, templates.GroupDetail(data))
}
func (a *App) groupEditPage(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	group, err := a.client.GetGroup(r.Context(), item.Token, r.PathValue("id"))
	if err != nil || group == nil {
		a.renderError(w, r, "Edit group", "groups", notFound(err))
		return
	}
	groups, _ := a.client.ListGroups(r.Context(), item.Token)
	data := templates.GroupData{LayoutData: a.layout(r, "Edit "+group.Name, "groups"), Group: *group, Groups: groups}
	a.render(w, r, http.StatusOK, templates.GroupEditForm(data))
}
func (a *App) groupEdit(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	id := r.PathValue("id")
	group, err := a.client.GetGroup(r.Context(), item.Token, id)
	if err != nil || group == nil {
		a.renderError(w, r, "Edit group", "groups", notFound(err))
		return
	}
	nextID := id
	var newName string
	if r.Form.Has("name") {
		newName = strings.TrimSpace(r.FormValue("name"))
		if !safeName.MatchString(newName) {
			a.mutationError(w, r, "Edit group", "groups", validationError(), "Name must use lowercase letters, numbers, dot, underscore or hyphen.")
			return
		}
		if newName != group.Name {
			nextID = newName
		} else {
			newName = ""
		}
	}
	changedAttrs := []string{}
	steps := []func() error{}
	if r.Form.Has("description") {
		description := strings.TrimSpace(r.FormValue("description"))
		if description != group.Description {
			changedAttrs = append(changedAttrs, "description")
			if description == "" {
				steps = append(steps, func() error { return a.client.ClearGroupDescription(r.Context(), item.Token, id) })
			} else {
				desc := description
				steps = append(steps, func() error { return a.client.SetGroupDescription(r.Context(), item.Token, id, desc) })
			}
		}
	}
	if r.Form.Has("emails") {
		emails, err := domain.ParseEmails(r.FormValue("emails"))
		if err != nil {
			a.mutationError(w, r, "Edit group", "groups", validationError(), err.Error())
			return
		}
		if !equalStringSlices(emails, group.Emails) {
			changedAttrs = append(changedAttrs, "mail")
			if len(emails) == 0 {
				steps = append(steps, func() error { return a.client.ClearGroupEmails(r.Context(), item.Token, id) })
			} else {
				mailCopy := append([]string(nil), emails...)
				steps = append(steps, func() error { return a.client.SetGroupEmails(r.Context(), item.Token, id, mailCopy) })
			}
		}
	}
	if managedBy := strings.TrimSpace(r.FormValue("managed_by")); managedBy != "" && managedBy != group.ManagedBy && !strings.HasPrefix(group.ManagedBy, managedBy+"@") {
		changedAttrs = append(changedAttrs, "entry_managed_by")
		mgr := managedBy
		steps = append(steps, func() error { return a.client.SetGroupManagedBy(r.Context(), item.Token, id, mgr) })
	}
	if newName != "" {
		changedAttrs = append(changedAttrs, "name")
		renamed := newName
		steps = append(steps, func() error { return a.client.RenameGroup(r.Context(), item.Token, id, renamed) })
	}
	if len(steps) == 0 {
		http.Redirect(w, r, "/groups/"+url.PathEscape(id)+"?flash=No+changes+to+save", http.StatusSeeOther)
		return
	}
	err = a.mutate(r, item, "group.update", "group", id, map[string]string{"attributes": strings.Join(changedAttrs, ",")}, func() error {
		for _, step := range steps {
			if err := step(); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		a.mutationError(w, r, "Edit group", "groups", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/groups/"+url.PathEscape(nextID)+"?flash=Group+updated", http.StatusSeeOther)
}
func (a *App) groupDeletePage(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	group, err := a.client.GetGroup(r.Context(), item.Token, r.PathValue("id"))
	if err != nil || group == nil {
		a.renderError(w, r, "Delete group", "groups", notFound(err))
		return
	}
	a.render(w, r, http.StatusOK, templates.DeleteGroup(templates.GroupData{LayoutData: a.layout(r, "Delete "+group.Name, "groups"), Group: *group}))
}
func (a *App) groupDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !a.requireRecent(w, r, "/groups/"+url.PathEscape(id)+"/delete") {
		return
	}
	if r.FormValue("confirmation") != id {
		a.mutationError(w, r, "Delete group", "groups", validationError(), "Confirmation did not match the group name.")
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "group.delete", "group", id, map[string]string{"behavior": "Kanidm recycle bin"}, func() error { return a.client.DeleteGroup(r.Context(), item.Token, id) }); err != nil {
		a.mutationError(w, r, "Delete group", "groups", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/groups?flash=Group+deleted", http.StatusSeeOther)
}
func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
func (a *App) groupMemberAdd(w http.ResponseWriter, r *http.Request) { a.groupMemberChange(w, r, true) }
func (a *App) groupMemberRemove(w http.ResponseWriter, r *http.Request) {
	a.groupMemberChange(w, r, false)
}
func (a *App) groupMemberChange(w http.ResponseWriter, r *http.Request, add bool) {
	item := current(r)
	groupID, member := r.PathValue("id"), strings.TrimSpace(r.FormValue("member"))
	if member == "" {
		a.mutationError(w, r, "Group", "groups", validationError(), "Member identifier is required.")
		return
	}
	action := "group.member.remove"
	op := func() error { return a.client.RemoveGroupMember(r.Context(), item.Token, groupID, member) }
	flash := "Member+removed"
	if add {
		action = "group.member.add"
		op = func() error { return a.client.AddGroupMember(r.Context(), item.Token, groupID, member) }
		flash = "Member+added"
	}
	err := a.mutate(r, item, action, "group", groupID, map[string]string{"member_identifier": member}, op)
	if err != nil {
		a.mutationError(w, r, "Group", "groups", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/groups/"+url.PathEscape(groupID)+"?flash="+flash, http.StatusSeeOther)
}

func (a *App) event(r *http.Request, item session.Session, action, targetType, targetID, result, category string, metadata map[string]string) audit.Event {
	return audit.Event{RequestID: rid(r), OperatorUUID: item.UserUUID, OperatorSPN: item.Principal, Action: action, TargetType: targetType, TargetID: targetID, Result: result, APICategory: category, Metadata: metadata}
}
func (a *App) mutate(r *http.Request, item session.Session, action, targetType, targetID string, metadata map[string]string, op func() error) error {
	if err := a.audit.Check(); err != nil {
		return err
	}
	err := op()
	result, category := "success", "ok"
	if err != nil {
		result, category = "failure", categoryOf(err)
	}
	auditErr := a.audit.Record(a.event(r, item, action, targetType, targetID, result, category, metadata))
	logArgs := []any{"request_id", rid(r), "operator_uuid", item.UserUUID, "operator_spn", item.Principal, "action", action, "target_type", targetType, "target_id", targetID, "result", result, "api_category", category}
	var apiErr *kanidm.APIError
	if errors.As(err, &apiErr) {
		logArgs = append(logArgs, "status", apiErr.Status, "operation", apiErr.Operation)
		if apiErr.Code != "" {
			logArgs = append(logArgs, "kanidm_error", apiErr.Code)
		}
	}
	a.logger.Info("administrative mutation", logArgs...)
	if auditErr != nil {
		return auditErr
	}
	return err
}
func categoryOf(err error) string {
	var api *kanidm.APIError
	if errors.As(err, &api) {
		return string(api.Category)
	}
	if errors.Is(err, audit.ErrUnavailable) {
		return "audit_unavailable"
	}
	return "internal"
}
func notFound(err error) error {
	if err != nil {
		return err
	}
	return &kanidm.APIError{Category: kanidm.NotFound, Status: 404, SafeMessage: "The requested object was not found"}
}
func validationError() error {
	return &kanidm.APIError{Category: kanidm.Validation, Status: http.StatusBadRequest, SafeMessage: "Validation failed"}
}
func statusFor(err error) int {
	var api *kanidm.APIError
	if errors.As(err, &api) {
		switch api.Category {
		case kanidm.PermissionDenied:
			return http.StatusForbidden
		case kanidm.NotFound:
			return http.StatusNotFound
		case kanidm.Conflict:
			return http.StatusConflict
		case kanidm.Validation:
			return http.StatusBadRequest
		case kanidm.Unavailable:
			return http.StatusBadGateway
		case kanidm.Unauthorized:
			return http.StatusUnauthorized
		}
	}
	if errors.Is(err, audit.ErrUnavailable) {
		return http.StatusServiceUnavailable
	}
	return http.StatusInternalServerError
}
func (a *App) renderError(w http.ResponseWriter, r *http.Request, title, active string, err error) {
	data := a.layout(r, title, active)
	data.Error = safeError(err)
	a.render(w, r, statusFor(err), templates.Layout(data))
}
func (a *App) mutationError(w http.ResponseWriter, r *http.Request, title, active string, err error, message string) {
	data := a.layout(r, title, active)
	data.Error = message
	a.render(w, r, statusFor(err), templates.Layout(data))
}

func (a *App) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	trusted := a.isTrustedProxy(r)
	if trusted {
		chain := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
		for index := len(chain) - 1; index >= 0; index-- {
			candidate := strings.TrimSpace(chain[index])
			candidateIP := net.ParseIP(candidate)
			if candidateIP == nil {
				continue
			}
			candidateTrusted := false
			for _, network := range a.trusted {
				if network.Contains(candidateIP) {
					candidateTrusted = true
					break
				}
			}
			if !candidateTrusted {
				return candidate
			}
		}
	}
	return host
}

func (a *App) isTrustedProxy(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	for _, network := range a.trusted {
		if ip != nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

type loginLimiter struct {
	mu      sync.Mutex
	entries map[string]limitEntry
	limit   int
	maxSize int
}
type limitEntry struct {
	start time.Time
	count int
}

func newLoginLimiter(limit int) *loginLimiter {
	return &loginLimiter{entries: map[string]limitEntry{}, limit: limit, maxSize: 10000}
}
func (l *loginLimiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if _, exists := l.entries[key]; !exists && len(l.entries) >= l.maxSize {
		for candidate, value := range l.entries {
			if now.Sub(value.start) > 5*time.Minute {
				delete(l.entries, candidate)
			}
		}
		for len(l.entries) >= l.maxSize {
			var oldestKey string
			var oldestStart time.Time
			for candidate, value := range l.entries {
				if oldestKey == "" || value.start.Before(oldestStart) {
					oldestKey = candidate
					oldestStart = value.start
				}
			}
			if oldestKey == "" {
				break
			}
			delete(l.entries, oldestKey)
		}
	}
	entry := l.entries[key]
	if now.Sub(entry.start) > 5*time.Minute {
		entry = limitEntry{start: now}
	}
	entry.count++
	l.entries[key] = entry
	return entry.count <= l.limit
}
