package templates

import (
	"encoding/json"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/a-h/templ"
)

type RecycleBinData struct {
	LayoutData
	Entries     []domain.RecycledEntry
	Query, Sort string
}
type RecycleBinEntryData struct {
	LayoutData
	Entry domain.RecycledEntry
	Raw   string
}

func RecycleBin(data RecycleBinData) templ.Component {
	return withLayout(data.LayoutData, "recycle-bin", `<div class="page-header"><h1 class="page-title">Recycle Bin</h1></div><div class="card mt-3"><div class="card-body border-bottom"><form method="get" class="row g-2" hx-get="/recycle-bin" hx-target="#recycle-table" hx-push-url="true"><div class="col"><input class="form-control" name="q" value="{{.Query}}" placeholder="Filter recycled entries"></div><div class="col-auto"><select class="form-select" name="sort"><option value="name">Name</option><option value="category">Category</option></select></div></form></div>`+recycleTableHTML+`</div>`, data)
}

const recycleTableHTML = `<div id="recycle-table" class="table-responsive">{{if not .Entries}}<div class="empty py-5"><p class="empty-title">Recycle bin is empty</p></div>{{else}}<table class="table card-table"><thead><tr><th>Name</th><th>Display name</th><th>UUID</th><th>Category</th><th>Classes</th></tr></thead><tbody>{{range .Entries}}<tr><td><a href="/recycle-bin/{{path .Identifier}}">{{if .Name}}{{.Name}}{{else}}{{.ID}}{{end}}</a></td><td>{{.DisplayName}}</td><td><code>{{.ID}}</code></td><td>{{.Category}}</td><td>{{join .Classes ", "}}</td></tr>{{end}}</tbody></table>{{end}}</div>`

func RecycleBinTable(entries []domain.RecycledEntry) templ.Component {
	return htmlComponent("recycle-table", recycleTableHTML, struct{ Entries []domain.RecycledEntry }{entries})
}
func RecycleBinEntry(data RecycleBinEntryData) templ.Component {
	raw, _ := json.MarshalIndent(data.Entry.Attrs, "", "  ")
	data.Raw = string(raw)
	return withLayout(data.LayoutData, "recycle-entry", `<div class="content-narrow"><div class="card border-warning"><div class="card-header"><h1 class="card-title">Restore {{.Entry.Identifier}}</h1></div><div class="card-body"><div class="alert alert-warning">Restoring an object may restore references or permissions depending on Kanidm behavior. Generic editing is unavailable while recycled.</div><dl><dt>Display name</dt><dd>{{.Entry.DisplayName}}</dd><dt>UUID</dt><dd><code>{{.Entry.ID}}</code></dd><dt>Category</dt><dd>{{.Entry.Category}}</dd><dt>Classes</dt><dd>{{join .Entry.Classes ", "}}</dd></dl><details><summary>Read-only attributes</summary><pre><code>{{.Raw}}</code></pre></details><hr><form method="post" action="/recycle-bin/{{path .Entry.Identifier}}/revive"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><label class="form-label">Type {{.Entry.Identifier}} to confirm</label><input class="form-control mb-2" name="confirmation" required><button class="btn btn-warning">Restore entry</button> <a class="btn btn-link" href="/recycle-bin">Cancel</a></form></div></div></div>`, data)
}
