package httpapp

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/Lochnair/kanidm-admin/v2/web/templates"
)

func (a *App) systemGraph(w http.ResponseWriter, r *http.Request) {
	format, err := domain.ParseGraphFormat(r.URL.Query().Get("format"))
	if err != nil {
		a.renderError(w, r, "Membership Graph", "system", validationError())
		return
	}
	filters, err := domain.ParseGraphFilters(r.URL.Query()["filter"])
	if err != nil {
		a.renderError(w, r, "Membership Graph", "system", validationError())
		return
	}

	filterMap := make(map[string]bool, len(filters))
	for _, f := range filters {
		filterMap[string(f)] = true
	}

	token := current(r).Token
	var (
		groups          []domain.Group
		people          []domain.Person
		serviceAccounts []domain.ServiceAccount
	)
	if filterMap[string(domain.GraphObjectGroup)] || filterMap[string(domain.GraphObjectBuiltinGroup)] {
		groups, err = a.client.ListGroups(r.Context(), token)
		if err != nil {
			a.renderError(w, r, "Membership Graph", "system", err)
			return
		}
	}
	if filterMap[string(domain.GraphObjectPerson)] {
		people, err = a.client.ListPeople(r.Context(), token)
		if err != nil {
			a.renderError(w, r, "Membership Graph", "system", err)
			return
		}
	}
	if filterMap[string(domain.GraphObjectServiceAccount)] {
		serviceAccounts, err = a.client.ListServiceAccounts(r.Context(), token)
		if err != nil {
			a.renderError(w, r, "Membership Graph", "system", err)
			return
		}
	}

	graph := domain.BuildMembershipGraph(groups, people, serviceAccounts, filters)
	rendered, err := domain.RenderMembershipGraph(graph, format)
	if err != nil {
		a.renderError(w, r, "Membership Graph", "system", err)
		return
	}

	if r.URL.Query().Get("download") == "1" {
		filename := fmt.Sprintf("kanidm-membership-graph%s", format.FileExtension())
		w.Header().Set("Content-Type", format.ContentType())
		w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(rendered))
		return
	}

	dlQuery := url.Values{}
	dlQuery.Set("format", string(format))
	for _, f := range filters {
		dlQuery.Add("filter", string(f))
	}
	dlQuery.Set("download", "1")

	data := templates.SystemGraphData{
		LayoutData:  a.layout(r, "Membership Graph", "system"),
		Format:      format,
		Filters:     filterMap,
		DownloadURL: "/system/graph?" + dlQuery.Encode(),
		Output:      rendered,
		NodeCount:   len(graph.Nodes),
		EdgeCount:   len(graph.Edges),
	}
	a.render(w, r, http.StatusOK, templates.SystemGraph(data))
}

func (a *App) systemIdentifyUser(w http.ResponseWriter, r *http.Request) {
	token := current(r).Token
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	people, _ := a.client.ListPeople(r.Context(), token)
	data := templates.SystemIdentifyUserData{
		LayoutData: a.layout(r, "Identify User", "system"),
		TargetID:   target,
		People:     people,
	}
	data.Flash = r.URL.Query().Get("flash")
	a.render(w, r, http.StatusOK, templates.SystemIdentifyUser(data))
}

func (a *App) systemIdentifyUserSubmit(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	people, _ := a.client.ListPeople(r.Context(), item.Token)

	renderFormError := func(status int, target, msg string) {
		data := templates.SystemIdentifyUserData{
			LayoutData: a.layout(r, "Identify User", "system"),
			TargetID:   target,
			People:     people,
			FormError:  msg,
		}
		a.render(w, r, status, templates.SystemIdentifyUser(data))
	}

	rawTarget := r.FormValue("target_id")
	targetID, err := domain.ValidateIdentifyTarget(rawTarget)
	if err != nil {
		renderFormError(http.StatusBadRequest, strings.TrimSpace(rawTarget), err.Error())
		return
	}

	action, err := domain.ParseIdentifyUserAction(r.FormValue("action"))
	if err != nil {
		renderFormError(http.StatusBadRequest, targetID, err.Error())
		return
	}

	req := domain.IdentifyUserRequest{Action: action}
	if action == domain.IdentifyUserActionSubmit {
		code, err := domain.ParseIdentifyTOTP(r.FormValue("totp"))
		r.Form.Set("totp", "")
		if err != nil {
			renderFormError(http.StatusBadRequest, targetID, err.Error())
			return
		}
		req.OtherTOTP = code
	}

	var resp *domain.IdentifyUserResponse
	metadata := map[string]string{
		"step": string(action),
	}
	if err := a.mutate(r, item, "person.identify_user", "person", targetID, metadata, func() error {
		var callErr error
		resp, callErr = a.client.IdentifyUser(r.Context(), item.Token, targetID, req)
		if callErr == nil && resp != nil {
			metadata["outcome"] = string(resp.Kind)
		}
		return callErr
	}); err != nil {
		a.mutationError(w, r, "Identify User", "system", err, safeError(err))
		return
	}

	data := templates.SystemIdentifyUserData{
		LayoutData: a.layout(r, "Identify User", "system"),
		TargetID:   targetID,
		People:     people,
		Result:     resp,
		LastAction: action,
	}
	a.render(w, r, http.StatusOK, templates.SystemIdentifyUser(data))
}
