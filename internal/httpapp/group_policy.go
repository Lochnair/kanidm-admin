package httpapp

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func groupFlash(w http.ResponseWriter, r *http.Request, id, flash string) {
	http.Redirect(w, r, "/groups/"+url.PathEscape(id)+"?flash="+flash, http.StatusSeeOther)
}

func (a *App) groupMembersSet(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	id := r.PathValue("id")
	members, err := domain.ParseGroupMembers(r.FormValue("members"))
	if err != nil {
		a.mutationError(w, r, "Set group members", "groups", validationError(), err.Error())
		return
	}
	err = a.mutate(r, item, "group.members.set", "group", id, map[string]string{
		"member_count": strconv.Itoa(len(members)),
	}, func() error {
		return a.client.SetGroupMembers(r.Context(), item.Token, id, members)
	})
	if err != nil {
		a.mutationError(w, r, "Set group members", "groups", err, safeError(err))
		return
	}
	groupFlash(w, r, id, "Group+members+updated")
}

func (a *App) groupMembersPurge(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !a.requireRecent(w, r, "/groups/"+url.PathEscape(id)) {
		return
	}
	if r.FormValue("confirmation") != id {
		a.mutationError(w, r, "Purge group members", "groups", validationError(), "Confirmation did not match the group name.")
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "group.members.purge", "group", id, nil, func() error {
		return a.client.PurgeGroupMembers(r.Context(), item.Token, id)
	}); err != nil {
		a.mutationError(w, r, "Purge group members", "groups", err, safeError(err))
		return
	}
	groupFlash(w, r, id, "Group+members+purged")
}

func (a *App) groupAccountPolicyEnable(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !a.requireRecent(w, r, "/groups/"+url.PathEscape(id)) {
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "group.account_policy.enable", "group", id, nil, func() error {
		return a.client.EnableGroupAccountPolicy(r.Context(), item.Token, id)
	}); err != nil {
		a.mutationError(w, r, "Enable account policy", "groups", err, safeError(err))
		return
	}
	groupFlash(w, r, id, "Account+policy+enabled")
}

func equalUint32Ptr(a, b *uint32) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func equalBoolPtr(a, b *bool) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func (a *App) groupAccountPolicyUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !a.requireRecent(w, r, "/groups/"+url.PathEscape(id)) {
		return
	}
	item := current(r)
	group, err := a.client.GetGroup(r.Context(), item.Token, id)
	if err != nil || group == nil {
		a.renderError(w, r, "Account policy", "groups", notFound(err))
		return
	}
	policy, err := domain.GroupAccountPolicyFromAttrs(group.Attrs)
	if err != nil {
		a.mutationError(w, r, "Account policy", "groups", err, safeError(err))
		return
	}
	if !policy.Enabled {
		a.mutationError(w, r, "Account policy", "groups", validationError(), "Enable account policy on this group before updating policy settings.")
		return
	}

	type policyStep struct {
		attr string
		run  func() error
	}
	steps := []policyStep{}

	if r.Form.Has("credential_type_minimum") {
		raw := strings.TrimSpace(r.FormValue("credential_type_minimum"))
		if raw != "" {
			val, err := domain.ValidateCredentialTypeMinimum(raw)
			if err != nil {
				a.mutationError(w, r, "Account policy", "groups", validationError(), err.Error())
				return
			}
			if val != policy.CredentialTypeMinimum {
				v := val
				steps = append(steps, policyStep{
					attr: "credential_type_minimum",
					run: func() error {
						return a.client.SetGroupCredentialTypeMinimum(r.Context(), item.Token, id, v)
					},
				})
			}
		}
	}

	type uint32PolicyField struct {
		formKey  string
		attrName string
		label    string
		current  *uint32
		set      func(uint32) error
		reset    func() error
	}
	uintFields := []uint32PolicyField{
		{
			formKey:  "password_minimum_length",
			attrName: "auth_password_minimum_length",
			label:    "Password minimum length",
			current:  policy.PasswordMinimumLength,
			set:      func(v uint32) error { return a.client.SetGroupPasswordMinimumLength(r.Context(), item.Token, id, v) },
			reset:    func() error { return a.client.ResetGroupPasswordMinimumLength(r.Context(), item.Token, id) },
		},
		{
			formKey:  "auth_expiry",
			attrName: "authsession_expiry",
			label:    "Auth session expiry",
			current:  policy.AuthExpiry,
			set:      func(v uint32) error { return a.client.SetGroupAuthExpiry(r.Context(), item.Token, id, v) },
			reset:    func() error { return a.client.ResetGroupAuthExpiry(r.Context(), item.Token, id) },
		},
		{
			formKey:  "privilege_expiry",
			attrName: "privilege_expiry",
			label:    "Privilege session expiry",
			current:  policy.PrivilegeExpiry,
			set:      func(v uint32) error { return a.client.SetGroupPrivilegeExpiry(r.Context(), item.Token, id, v) },
			reset:    func() error { return a.client.ResetGroupPrivilegeExpiry(r.Context(), item.Token, id) },
		},
		{
			formKey:  "limit_search_max_results",
			attrName: "limit_search_max_results",
			label:    "Limit search max results",
			current:  policy.LimitSearchMaxResults,
			set:      func(v uint32) error { return a.client.SetGroupLimitSearchMaxResults(r.Context(), item.Token, id, v) },
			reset:    func() error { return a.client.ResetGroupLimitSearchMaxResults(r.Context(), item.Token, id) },
		},
		{
			formKey:  "limit_search_max_filter_test",
			attrName: "limit_search_max_filter_test",
			label:    "Limit search max filter test",
			current:  policy.LimitSearchMaxFilterTest,
			set:      func(v uint32) error { return a.client.SetGroupLimitSearchMaxFilterTest(r.Context(), item.Token, id, v) },
			reset:    func() error { return a.client.ResetGroupLimitSearchMaxFilterTest(r.Context(), item.Token, id) },
		},
	}

	for _, f := range uintFields {
		if !r.Form.Has(f.formKey) {
			continue
		}
		parsed, err := domain.ParseOptionalUint32(r.FormValue(f.formKey), f.label)
		if err != nil {
			a.mutationError(w, r, "Account policy", "groups", validationError(), err.Error())
			return
		}
		if equalUint32Ptr(parsed, f.current) {
			continue
		}
		field := f
		if parsed == nil {
			steps = append(steps, policyStep{attr: field.attrName, run: field.reset})
		} else {
			v := *parsed
			steps = append(steps, policyStep{attr: field.attrName, run: func() error { return field.set(v) }})
		}
	}

	if r.Form.Has("webauthn_attestation_ca_list") {
		raw := strings.TrimSpace(r.FormValue("webauthn_attestation_ca_list"))
		if raw != "" {
			validated, err := domain.ValidateWebAuthnAttestationCAList(raw)
			if err != nil {
				a.mutationError(w, r, "Account policy", "groups", validationError(), err.Error())
				return
			}
			caList := validated
			steps = append(steps, policyStep{
				attr: "webauthn_attestation_ca_list",
				run: func() error {
					return a.client.SetGroupWebAuthnAttestationCAList(r.Context(), item.Token, id, caList)
				},
			})
		}
	}

	if r.Form.Has("allow_primary_cred_fallback") {
		raw := strings.TrimSpace(r.FormValue("allow_primary_cred_fallback"))
		if raw != "" {
			parsed, err := strconv.ParseBool(raw)
			if err != nil {
				a.mutationError(w, r, "Account policy", "groups", validationError(), "Allow primary credential fallback must be true or false.")
				return
			}
			if !equalBoolPtr(&parsed, policy.AllowPrimaryCredFallback) {
				allow := parsed
				steps = append(steps, policyStep{
					attr: "allow_primary_cred_fallback",
					run: func() error {
						return a.client.SetGroupAllowPrimaryCredFallback(r.Context(), item.Token, id, allow)
					},
				})
			}
		}
	}

	if len(steps) == 0 {
		groupFlash(w, r, id, "No+account+policy+changes+to+save")
		return
	}

	requestedAttrs := make([]string, 0, len(steps))
	for _, step := range steps {
		requestedAttrs = append(requestedAttrs, step.attr)
	}
	meta := map[string]string{
		"attributes": strings.Join(requestedAttrs, ","),
	}
	var appliedAttrs []string
	var failedAttr string

	err = a.mutate(r, item, "group.account_policy.update", "group", id, meta, func() error {
		for _, step := range steps {
			if err := step.run(); err != nil {
				failedAttr = step.attr
				if len(appliedAttrs) > 0 {
					meta["applied_attributes"] = strings.Join(appliedAttrs, ",")
				}
				meta["failed_attribute"] = failedAttr
				return err
			}
			appliedAttrs = append(appliedAttrs, step.attr)
		}
		meta["applied_attributes"] = strings.Join(appliedAttrs, ",")
		return nil
	})
	if err != nil {
		msg := safeError(err)
		if len(appliedAttrs) > 0 {
			if failedAttr != "" {
				msg = fmt.Sprintf("%s Partial update: applied %s before %s failed.", msg, strings.Join(appliedAttrs, ", "), failedAttr)
			} else {
				msg = fmt.Sprintf("%s All policy changes were applied (%s), but audit recording failed.", msg, strings.Join(appliedAttrs, ", "))
			}
		} else if failedAttr != "" {
			msg = fmt.Sprintf("%s Failed while updating %s.", msg, failedAttr)
		}
		a.mutationError(w, r, "Account policy", "groups", err, msg)
		return
	}
	groupFlash(w, r, id, "Account+policy+updated")
}

func (a *App) groupAccountPolicyReset(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !a.requireRecent(w, r, "/groups/"+url.PathEscape(id)) {
		return
	}
	item := current(r)
	field := strings.TrimSpace(r.FormValue("field"))

	var attrName string
	var op func() error
	switch field {
	case "credential_type_minimum":
		attrName = "credential_type_minimum"
		op = func() error { return a.client.ResetGroupCredentialTypeMinimum(r.Context(), item.Token, id) }
	case "password_minimum_length":
		attrName = "auth_password_minimum_length"
		op = func() error { return a.client.ResetGroupPasswordMinimumLength(r.Context(), item.Token, id) }
	case "auth_expiry":
		attrName = "authsession_expiry"
		op = func() error { return a.client.ResetGroupAuthExpiry(r.Context(), item.Token, id) }
	case "privilege_expiry":
		attrName = "privilege_expiry"
		op = func() error { return a.client.ResetGroupPrivilegeExpiry(r.Context(), item.Token, id) }
	case "webauthn_attestation_ca_list":
		attrName = "webauthn_attestation_ca_list"
		op = func() error { return a.client.ResetGroupWebAuthnAttestationCAList(r.Context(), item.Token, id) }
	case "limit_search_max_results":
		attrName = "limit_search_max_results"
		op = func() error { return a.client.ResetGroupLimitSearchMaxResults(r.Context(), item.Token, id) }
	case "limit_search_max_filter_test":
		attrName = "limit_search_max_filter_test"
		op = func() error { return a.client.ResetGroupLimitSearchMaxFilterTest(r.Context(), item.Token, id) }
	case "allow_primary_cred_fallback":
		attrName = "allow_primary_cred_fallback"
		op = func() error { return a.client.ResetGroupAllowPrimaryCredFallback(r.Context(), item.Token, id) }
	default:
		a.mutationError(w, r, "Reset account policy", "groups", validationError(), fmt.Sprintf("Unsupported account policy reset field %q.", field))
		return
	}

	if err := a.mutate(r, item, "group.account_policy.reset", "group", id, map[string]string{
		"attribute": attrName,
	}, op); err != nil {
		a.mutationError(w, r, "Reset account policy", "groups", err, safeError(err))
		return
	}
	groupFlash(w, r, id, "Account+policy+attribute+reset")
}
