package templates

import (
	"strconv"
	"strings"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/a-h/templ"
)

func GroupBulkMembershipCard(group domain.Group, csrf string) templ.Component {
	data := struct {
		Name, MembersText, CSRF string
		MemberCount             int
	}{
		Name:        group.Name,
		MembersText: strings.Join(group.Members, "\n"),
		CSRF:        csrf,
		MemberCount: len(group.Members),
	}
	return htmlComponent("group-bulk-membership", `
<div class="card mt-3">
  <div class="card-header"><h2 class="card-title">Bulk membership</h2></div>
  <div class="card-body">
    <form method="post" action="/groups/{{path .Name}}/members/set">
      <input type="hidden" name="csrf" value="{{.CSRF}}">
      <label class="form-label required" for="bulk-members">Replace exact member list</label>
      <textarea class="form-control mb-2" id="bulk-members" name="members" rows="4" placeholder="One member identifier per line (or comma-separated)" required>{{.MembersText}}</textarea>
      <small class="form-hint mb-2">Replaces the entire member list with the identifiers above, removing any unlisted members.</small>
      <button class="btn btn-primary mt-2">Set members</button>
    </form>
    <hr>
    <form method="post" action="/groups/{{path .Name}}/members/purge">
      <input type="hidden" name="csrf" value="{{.CSRF}}">
      <label class="form-label text-danger" for="purge-confirm">Purge all members</label>
      <input class="form-control mb-2" id="purge-confirm" name="confirmation" placeholder="Type {{.Name}} to confirm" required autocomplete="off">
      <small class="form-hint mb-2">Removes all {{.MemberCount}} current member(s) from this group. Recent reauthentication is required.</small>
      <button class="btn btn-outline-danger mt-2">Purge all members</button>
    </form>
  </div>
</div>`, data)
}

func GroupAccountPolicyCard(id string, policy domain.GroupAccountPolicy, csrf string) templ.Component {
	u32Str := func(v *uint32) string {
		if v == nil {
			return ""
		}
		return strconv.FormatUint(uint64(*v), 10)
	}
	u32Display := func(v *uint32, suffix string) string {
		if v == nil {
			return "— (default)"
		}
		return strconv.FormatUint(uint64(*v), 10) + suffix
	}
	boolSelect := ""
	boolDisplay := "— (default)"
	if policy.AllowPrimaryCredFallback != nil {
		boolSelect = strconv.FormatBool(*policy.AllowPrimaryCredFallback)
		if *policy.AllowPrimaryCredFallback {
			boolDisplay = "Allowed (true)"
		} else {
			boolDisplay = "Disallowed (false)"
		}
	}
	credDisplay := policy.CredentialTypeMinimum
	if credDisplay == "" {
		credDisplay = "— (default)"
	}
	data := struct {
		ID, CSRF                      string
		Enabled                       bool
		CredMin, CredDisplay          string
		PassMinVal, PassMinDisplay    string
		AuthExpVal, AuthExpDisplay    string
		PrivExpVal, PrivExpDisplay    string
		CAListEntries                 []string
		MaxResVal, MaxResDisplay      string
		MaxFiltVal, MaxFiltDisplay    string
		FallbackVal, FallbackDisplay  string
		HasCredMin, HasPassMin        bool
		HasAuthExp, HasPrivExp        bool
		HasCAList, HasMaxRes          bool
		HasMaxFilt, HasFallback       bool
	}{
		ID:              id,
		CSRF:            csrf,
		Enabled:         policy.Enabled,
		CredMin:         policy.CredentialTypeMinimum,
		CredDisplay:     credDisplay,
		PassMinVal:      u32Str(policy.PasswordMinimumLength),
		PassMinDisplay:  u32Display(policy.PasswordMinimumLength, " characters"),
		AuthExpVal:      u32Str(policy.AuthExpiry),
		AuthExpDisplay:  u32Display(policy.AuthExpiry, " s"),
		PrivExpVal:      u32Str(policy.PrivilegeExpiry),
		PrivExpDisplay:  u32Display(policy.PrivilegeExpiry, " s"),
		CAListEntries:   policy.WebAuthnAttestationCAList,
		MaxResVal:       u32Str(policy.LimitSearchMaxResults),
		MaxResDisplay:   u32Display(policy.LimitSearchMaxResults, ""),
		MaxFiltVal:      u32Str(policy.LimitSearchMaxFilterTest),
		MaxFiltDisplay:  u32Display(policy.LimitSearchMaxFilterTest, ""),
		FallbackVal:     boolSelect,
		FallbackDisplay: boolDisplay,
		HasCredMin:      strings.TrimSpace(policy.CredentialTypeMinimum) != "",
		HasPassMin:      policy.PasswordMinimumLength != nil,
		HasAuthExp:      policy.AuthExpiry != nil,
		HasPrivExp:      policy.PrivilegeExpiry != nil,
		HasCAList:       len(policy.WebAuthnAttestationCAList) > 0,
		HasMaxRes:       policy.LimitSearchMaxResults != nil,
		HasMaxFilt:      policy.LimitSearchMaxFilterTest != nil,
		HasFallback:     policy.AllowPrimaryCredFallback != nil,
	}

	return htmlComponent("group-account-policy", `
<div class="card">
  <div class="card-header d-flex align-items-center">
    <h2 class="card-title">Account policy</h2>
    <span class="ms-auto badge {{if .Enabled}}bg-green-lt{{else}}bg-secondary-lt{{end}}">{{if .Enabled}}Enabled{{else}}Disabled{{end}}</span>
  </div>
  <div class="card-body">
    {{if not .Enabled}}
    <p class="text-secondary">Account policy is not enabled for this group. Enable it to configure credential, session, search, and WebAuthn policies for members. Recent reauthentication is required.</p>
    <form method="post" action="/groups/{{path .ID}}/account-policy/enable">
      <input type="hidden" name="csrf" value="{{.CSRF}}">
      <button class="btn btn-primary">Enable account policy</button>
    </form>
    {{else}}
    <dl class="row mb-3">
      <dt class="col-sm-6">Credential type minimum</dt><dd class="col-sm-6"><code>{{.CredDisplay}}</code></dd>
      <dt class="col-sm-6">Password minimum length</dt><dd class="col-sm-6">{{.PassMinDisplay}}</dd>
      <dt class="col-sm-6">Auth session expiry</dt><dd class="col-sm-6">{{.AuthExpDisplay}}</dd>
      <dt class="col-sm-6">Privilege session expiry</dt><dd class="col-sm-6">{{.PrivExpDisplay}}</dd>
      <dt class="col-sm-6">WebAuthn attestation CA list</dt><dd class="col-sm-6">{{if .HasCAList}}<ul class="mb-0 ps-3">{{range .CAListEntries}}<li>{{.}}</li>{{end}}</ul>{{else}}— (default){{end}}</dd>
      <dt class="col-sm-6">Search max results</dt><dd class="col-sm-6">{{.MaxResDisplay}}</dd>
      <dt class="col-sm-6">Search max filter test</dt><dd class="col-sm-6">{{.MaxFiltDisplay}}</dd>
      <dt class="col-sm-6">Allow primary cred fallback</dt><dd class="col-sm-6">{{.FallbackDisplay}}</dd>
    </dl>
    <form method="post" action="/groups/{{path .ID}}/account-policy/update">
      <input type="hidden" name="csrf" value="{{.CSRF}}">
      <div class="row">
        <div class="col-md-6 mb-2">
          <label class="form-label" for="ap-cred-min">Credential type minimum</label>
          <select class="form-select" id="ap-cred-min" name="credential_type_minimum">
            <option value="">Unchanged / default</option>
            <option value="any" {{if eq .CredMin "any"}}selected{{end}}>any</option>
            <option value="mfa" {{if eq .CredMin "mfa"}}selected{{end}}>mfa</option>
            <option value="passkey" {{if eq .CredMin "passkey"}}selected{{end}}>passkey</option>
            <option value="attested_passkey" {{if eq .CredMin "attested_passkey"}}selected{{end}}>attested_passkey</option>
          </select>
        </div>
        <div class="col-md-6 mb-2">
          <label class="form-label" for="ap-pass-min">Password minimum length</label>
          <input class="form-control" id="ap-pass-min" name="password_minimum_length" inputmode="numeric" value="{{.PassMinVal}}" placeholder="Default">
        </div>
        <div class="col-md-6 mb-2">
          <label class="form-label" for="ap-auth-exp">Auth session expiry (seconds)</label>
          <input class="form-control" id="ap-auth-exp" name="auth_expiry" inputmode="numeric" value="{{.AuthExpVal}}" placeholder="Default">
        </div>
        <div class="col-md-6 mb-2">
          <label class="form-label" for="ap-priv-exp">Privilege session expiry (seconds)</label>
          <input class="form-control" id="ap-priv-exp" name="privilege_expiry" inputmode="numeric" value="{{.PrivExpVal}}" placeholder="Default">
        </div>
        <div class="col-md-6 mb-2">
          <label class="form-label" for="ap-max-res">Limit search max results</label>
          <input class="form-control" id="ap-max-res" name="limit_search_max_results" inputmode="numeric" value="{{.MaxResVal}}" placeholder="Default">
        </div>
        <div class="col-md-6 mb-2">
          <label class="form-label" for="ap-max-filt">Limit search max filter test</label>
          <input class="form-control" id="ap-max-filt" name="limit_search_max_filter_test" inputmode="numeric" value="{{.MaxFiltVal}}" placeholder="Default">
        </div>
        <div class="col-md-6 mb-2">
          <label class="form-label" for="ap-fallback">Allow primary credential fallback</label>
          <select class="form-select" id="ap-fallback" name="allow_primary_cred_fallback">
            <option value="">Unchanged / default</option>
            <option value="true" {{if eq .FallbackVal "true"}}selected{{end}}>Allowed (true)</option>
            <option value="false" {{if eq .FallbackVal "false"}}selected{{end}}>Disallowed (false)</option>
          </select>
        </div>
        <div class="col-12 mb-2">
          <label class="form-label" for="ap-ca-list">WebAuthn attestation CA list (JSON)</label>
          <textarea class="form-control font-monospace" id="ap-ca-list" name="webauthn_attestation_ca_list" rows="3" placeholder='{"cas": {...}}'></textarea>
          <small class="form-hint">Paste a JSON WebAuthn attestation CA list to replace; leave blank to keep current. Use Reset to clear. Recent reauthentication is required to save policy changes.</small>
        </div>
      </div>
      <button class="btn btn-primary mt-2">Save account policy</button>
    </form>
    {{if or .HasCredMin .HasPassMin .HasAuthExp .HasPrivExp .HasCAList .HasMaxRes .HasMaxFilt .HasFallback}}
    <hr>
    <div class="d-flex flex-wrap gap-2">
      {{if .HasCredMin}}<form method="post" action="/groups/{{path .ID}}/account-policy/reset"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="field" value="credential_type_minimum"><button class="btn btn-sm btn-outline-secondary">Reset credential minimum</button></form>{{end}}
      {{if .HasPassMin}}<form method="post" action="/groups/{{path .ID}}/account-policy/reset"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="field" value="password_minimum_length"><button class="btn btn-sm btn-outline-secondary">Reset password length</button></form>{{end}}
      {{if .HasAuthExp}}<form method="post" action="/groups/{{path .ID}}/account-policy/reset"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="field" value="auth_expiry"><button class="btn btn-sm btn-outline-secondary">Reset auth expiry</button></form>{{end}}
      {{if .HasPrivExp}}<form method="post" action="/groups/{{path .ID}}/account-policy/reset"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="field" value="privilege_expiry"><button class="btn btn-sm btn-outline-secondary">Reset privilege expiry</button></form>{{end}}
      {{if .HasCAList}}<form method="post" action="/groups/{{path .ID}}/account-policy/reset"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="field" value="webauthn_attestation_ca_list"><button class="btn btn-sm btn-outline-secondary">Reset WebAuthn CA list</button></form>{{end}}
      {{if .HasMaxRes}}<form method="post" action="/groups/{{path .ID}}/account-policy/reset"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="field" value="limit_search_max_results"><button class="btn btn-sm btn-outline-secondary">Reset search max results</button></form>{{end}}
      {{if .HasMaxFilt}}<form method="post" action="/groups/{{path .ID}}/account-policy/reset"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="field" value="limit_search_max_filter_test"><button class="btn btn-sm btn-outline-secondary">Reset search max filter test</button></form>{{end}}
      {{if .HasFallback}}<form method="post" action="/groups/{{path .ID}}/account-policy/reset"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="field" value="allow_primary_cred_fallback"><button class="btn btn-sm btn-outline-secondary">Reset primary cred fallback</button></form>{{end}}
    </div>
    {{end}}
    {{end}}
  </div>
</div>`, data)
}
