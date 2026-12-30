package templates

import (
	"encoding/json"
	"strings"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/a-h/templ"
)

type SystemMessagesData struct {
	LayoutData
	Tabs      []SystemTab
	ActiveTab string
	Messages  []domain.OutboundMessage
}

type SystemMessageDetailData struct {
	LayoutData
	Tabs      []SystemTab
	ActiveTab string
	Message   domain.OutboundMessage
	Raw       string
}

type SystemApplicationsData struct {
	LayoutData
	Tabs         []SystemTab
	ActiveTab    string
	Applications []domain.ScimApplication
}

type SystemApplicationDetailData struct {
	LayoutData
	Tabs        []SystemTab
	ActiveTab   string
	Application domain.ScimApplication
	Raw         string
}

type SystemSyncAccountsData struct {
	LayoutData
	Tabs      []SystemTab
	ActiveTab string
	Accounts  []domain.SyncAccount
}

type SystemSyncAccountDetailData struct {
	LayoutData
	Tabs                []SystemTab
	ActiveTab           string
	Account             domain.SyncAccount
	YieldAttributesText string
	Raw                 string
}

func SystemMessages(data SystemMessagesData) templ.Component {
	data.Tabs = SystemTabs
	data.ActiveTab = "messages"
	return withLayout(data.LayoutData, "system-messages", systemHeaderHTML+`
<div class="row g-3">
	<div class="col-lg-8">
		<div class="card">
			<div class="card-header"><h2 class="card-title">Outbound Message Queue</h2></div>
			<div class="table-responsive">
				{{if not .Messages}}
				<div class="empty py-5"><p class="empty-title">No outbound messages in queue</p></div>
				{{else}}
				<table class="table card-table">
					<thead><tr><th>Message ID</th><th>Status</th><th>Send after</th><th>Delete after</th><th class="text-end">Actions</th></tr></thead>
					<tbody>
						{{range .Messages}}
						<tr>
							<td>
								<a href="/system/messages/{{path .ID}}"><code>{{.ID}}</code></a>
								{{if .Template}}<div class="text-secondary small">{{.Template}}</div>{{end}}
							</td>
							<td>
								{{if .IsSent}}
								<span class="badge bg-green-lt">Sent</span>
								<div class="text-secondary small">{{.SentAt}}</div>
								{{else}}
								<span class="badge bg-yellow-lt">Queued</span>
								{{end}}
							</td>
							<td class="text-secondary small">{{if .SendAfter}}{{.SendAfter}}{{else}}—{{end}}</td>
							<td class="text-secondary small">{{if .DeleteAfter}}{{.DeleteAfter}}{{else}}—{{end}}</td>
							<td class="text-end text-nowrap">
								<a class="btn btn-outline-secondary btn-sm" href="/system/messages/{{path .ID}}">Inspect</a>
								{{if not .IsSent}}
								<form method="post" action="/system/messages/{{path .ID}}/sent" class="d-inline">
									<input type="hidden" name="csrf" value="{{$.Session.CSRF}}">
									<button class="btn btn-outline-primary btn-sm" type="submit">Mark sent</button>
								</form>
								{{end}}
								<form method="post" action="/system/messages/{{path .ID}}/resend" class="d-inline">
									<input type="hidden" name="csrf" value="{{$.Session.CSRF}}">
									<button class="btn btn-outline-warning btn-sm" type="submit">Resend</button>
								</form>
							</td>
						</tr>
						{{end}}
					</tbody>
				</table>
				{{end}}
			</div>
		</div>
	</div>

	<div class="col-lg-4">
		<div class="card">
			<div class="card-header"><h2 class="card-title">Send Test Message</h2></div>
			<div class="card-body">
				<p class="text-secondary small">Queue a test outbound message for a person account to verify mail delivery.</p>
				<form method="post" action="/system/messages/send-test">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<label class="form-label" for="test-msg-person">Recipient person (name or UUID)</label>
					<input class="form-control mb-3" id="test-msg-person" name="person" placeholder="alice" maxlength="256" required>
					<button class="btn btn-primary" type="submit">Queue test message</button>
				</form>
			</div>
		</div>
	</div>
</div>`, data)
}

func SystemMessageDetail(data SystemMessageDetailData) templ.Component {
	data.Tabs = SystemTabs
	data.ActiveTab = "messages"
	raw, _ := json.MarshalIndent(data.Message.Raw, "", "  ")
	data.Raw = string(raw)
	return withLayout(data.LayoutData, "system-message-detail", systemHeaderHTML+`
<div class="mb-3">
	<a class="btn btn-outline-secondary btn-sm" href="/system/messages">← Back to Message Queue</a>
</div>
<div class="row g-3">
	<div class="col-lg-6">
		<div class="card">
			<div class="card-header"><h2 class="card-title">Message Details</h2></div>
			<div class="card-body">
				<dl class="row mb-0">
					<dt class="col-sm-4">Message ID</dt><dd class="col-sm-8"><code>{{.Message.ID}}</code></dd>
					<dt class="col-sm-4">Status</dt><dd class="col-sm-8">{{if .Message.IsSent}}<span class="badge bg-green-lt">Sent</span>{{else}}<span class="badge bg-yellow-lt">Queued</span>{{end}}</dd>
					<dt class="col-sm-4">Sent at</dt><dd class="col-sm-8">{{if .Message.SentAt}}{{.Message.SentAt}}{{else}}—{{end}}</dd>
					<dt class="col-sm-4">Send after</dt><dd class="col-sm-8">{{if .Message.SendAfter}}{{.Message.SendAfter}}{{else}}—{{end}}</dd>
					<dt class="col-sm-4">Delete after</dt><dd class="col-sm-8">{{if .Message.DeleteAfter}}{{.Message.DeleteAfter}}{{else}}—{{end}}</dd>
					<dt class="col-sm-4">Template</dt><dd class="col-sm-8">{{if .Message.Template}}<code>{{.Message.Template}}</code>{{else}}—{{end}}</dd>
					<dt class="col-sm-4">Recipients</dt>
					<dd class="col-sm-8">
						{{if .Message.Recipients}}
						{{range .Message.Recipients}}<div><code>{{.}}</code></div>{{end}}
						{{else}}—{{end}}
					</dd>
				</dl>
			</div>
			<div class="card-footer d-flex gap-2">
				<form method="post" action="/system/messages/{{path .Message.ID}}/sent">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<button class="btn btn-primary" type="submit">Mark as sent</button>
				</form>
				<form method="post" action="/system/messages/{{path .Message.ID}}/resend">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<button class="btn btn-outline-warning" type="submit">Resend</button>
				</form>
			</div>
		</div>
	</div>
	<div class="col-lg-6">
		<div class="card">
			<div class="card-header"><h2 class="card-title">Raw SCIM Payload</h2></div>
			<div class="card-body">
				<pre class="mb-0"><code>{{.Raw}}</code></pre>
			</div>
		</div>
	</div>
</div>`, data)
}

func SystemApplications(data SystemApplicationsData) templ.Component {
	data.Tabs = SystemTabs
	data.ActiveTab = "applications"
	return withLayout(data.LayoutData, "system-applications", systemHeaderHTML+`
<div class="row g-3">
	<div class="col-lg-8">
		<div class="card">
			<div class="card-header"><h2 class="card-title">Client Applications</h2></div>
			<div class="table-responsive">
				{{if not .Applications}}
				<div class="empty py-5"><p class="empty-title">No client applications configured</p></div>
				{{else}}
				<table class="table card-table">
					<thead><tr><th>Name</th><th>Display name</th><th>Linked group</th><th class="text-end">Action</th></tr></thead>
					<tbody>
						{{range .Applications}}
						<tr>
							<td>
								<a href="/system/applications/{{path .TargetID}}" class="fw-semibold"><code>{{.TargetID}}</code></a>
								{{if and .Name .ID}}<div class="text-secondary small"><code>{{.ID}}</code></div>{{end}}
							</td>
							<td>{{if .DisplayName}}{{.DisplayName}}{{else}}—{{end}}</td>
							<td>{{if .LinkedGroup}}<code>{{.LinkedGroup}}</code>{{else}}—{{end}}</td>
							<td class="text-end">
								<a class="btn btn-outline-secondary btn-sm" href="/system/applications/{{path .TargetID}}">Inspect</a>
							</td>
						</tr>
						{{end}}
					</tbody>
				</table>
				{{end}}
			</div>
		</div>
	</div>

	<div class="col-lg-4">
		<div class="card">
			<div class="card-header"><h2 class="card-title">Create Application</h2></div>
			<div class="card-body">
				<p class="text-secondary small">Create a client application for application-specific passwords linked to an access group.</p>
				<form method="post" action="/system/applications">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<div class="mb-3">
						<label class="form-label" for="app-name">Name</label>
						<input class="form-control" id="app-name" name="name" placeholder="imap_mail" maxlength="128" required>
					</div>
					<div class="mb-3">
						<label class="form-label" for="app-displayname">Display name</label>
						<input class="form-control" id="app-displayname" name="display_name" placeholder="IMAP Mail" maxlength="256" required>
					</div>
					<div class="mb-3">
						<label class="form-label" for="app-linked-group">Linked group (name or UUID)</label>
						<input class="form-control" id="app-linked-group" name="linked_group" placeholder="mail_users" maxlength="256" required>
					</div>
					<button class="btn btn-primary" type="submit">Create application</button>
				</form>
			</div>
		</div>
	</div>
</div>`, data)
}

func SystemApplicationDetail(data SystemApplicationDetailData) templ.Component {
	data.Tabs = SystemTabs
	data.ActiveTab = "applications"
	raw, _ := json.MarshalIndent(data.Application.Raw, "", "  ")
	data.Raw = string(raw)
	return withLayout(data.LayoutData, "system-application-detail", systemHeaderHTML+`
<div class="mb-3">
	<a class="btn btn-outline-secondary btn-sm" href="/system/applications">← Back to Applications</a>
</div>
<div class="row g-3">
	<div class="col-lg-6">
		<div class="card">
			<div class="card-header"><h2 class="card-title">Application Details</h2></div>
			<div class="card-body">
				<dl class="row mb-0">
					<dt class="col-sm-4">Name</dt><dd class="col-sm-8"><code>{{if .Application.Name}}{{.Application.Name}}{{else}}—{{end}}</code></dd>
					<dt class="col-sm-4">Display name</dt><dd class="col-sm-8">{{if .Application.DisplayName}}{{.Application.DisplayName}}{{else}}—{{end}}</dd>
					<dt class="col-sm-4">UUID</dt><dd class="col-sm-8"><code>{{if .Application.ID}}{{.Application.ID}}{{else}}—{{end}}</code></dd>
					<dt class="col-sm-4">Linked group</dt><dd class="col-sm-8">{{if .Application.LinkedGroup}}<code>{{.Application.LinkedGroup}}</code>{{else}}—{{end}}</dd>
				</dl>
			</div>
		</div>

		<div class="card border-danger mt-3">
			<div class="card-header"><h2 class="card-title text-danger">Delete Application</h2></div>
			<div class="card-body">
				<p class="text-secondary small">Deleting this client application revokes access to application passwords associated with it.</p>
				<form method="post" action="/system/applications/{{path .Application.TargetID}}/delete">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<input type="hidden" name="uuid" value="{{.Application.ID}}">
					<label class="form-label" for="delete-app-confirm">Type <code>{{.Application.TargetID}}</code> to confirm deletion</label>
					<input class="form-control mb-3" id="delete-app-confirm" name="confirmation" autocomplete="off" required>
					<button class="btn btn-danger" type="submit">Delete application</button>
				</form>
			</div>
		</div>
	</div>

	<div class="col-lg-6">
		<div class="card">
			<div class="card-header"><h2 class="card-title">Raw SCIM Payload</h2></div>
			<div class="card-body">
				<pre class="mb-0"><code>{{.Raw}}</code></pre>
			</div>
		</div>
	</div>
</div>`, data)
}

func SystemSyncAccounts(data SystemSyncAccountsData) templ.Component {
	data.Tabs = SystemTabs
	data.ActiveTab = "sync"
	return withLayout(data.LayoutData, "system-sync-accounts", systemHeaderHTML+`
<div class="row g-3">
	<div class="col-lg-8">
		<div class="card">
			<div class="card-header"><h2 class="card-title">External IDM Sync Accounts</h2></div>
			<div class="table-responsive">
				{{if not .Accounts}}
				<div class="empty py-5"><p class="empty-title">No sync accounts configured</p></div>
				{{else}}
				<table class="table card-table">
					<thead><tr><th>Name</th><th>Description</th><th>Credential portal</th><th>Yielded attributes</th><th class="text-end">Action</th></tr></thead>
					<tbody>
						{{range .Accounts}}
						<tr>
							<td>
								<a href="/system/sync/{{path .TargetID}}" class="fw-semibold"><code>{{.TargetID}}</code></a>
								{{if .ID}}<div class="text-secondary small"><code>{{.ID}}</code></div>{{end}}
							</td>
							<td class="text-secondary">{{if .Description}}{{.Description}}{{else}}—{{end}}</td>
							<td class="small">{{if .CredentialPortal}}<code>{{.CredentialPortal}}</code>{{else}}—{{end}}</td>
							<td>
								{{if .YieldAttributes}}
								<span class="badge bg-blue-lt">{{len .YieldAttributes}} yielded</span>
								{{else}}
								<span class="text-secondary">—</span>
								{{end}}
							</td>
							<td class="text-end">
								<a class="btn btn-outline-secondary btn-sm" href="/system/sync/{{path .TargetID}}">Manage</a>
							</td>
						</tr>
						{{end}}
					</tbody>
				</table>
				{{end}}
			</div>
		</div>
	</div>

	<div class="col-lg-4">
		<div class="card">
			<div class="card-header"><h2 class="card-title">Create Sync Account</h2></div>
			<div class="card-body">
				<p class="text-secondary small">Create a connector account for synchronising entries from an external IDM (such as FreeIPA or LDAP).</p>
				<form method="post" action="/system/sync">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<div class="mb-3">
						<label class="form-label" for="sync-name">Account name</label>
						<input class="form-control" id="sync-name" name="name" placeholder="ipa_sync" maxlength="128" required>
					</div>
					<div class="mb-3">
						<label class="form-label" for="sync-desc">Description (optional)</label>
						<input class="form-control" id="sync-desc" name="description" placeholder="FreeIPA production connector" maxlength="512">
					</div>
					<button class="btn btn-primary" type="submit">Create sync account</button>
				</form>
			</div>
		</div>
	</div>
</div>`, data)
}

func SystemSyncAccountDetail(data SystemSyncAccountDetailData) templ.Component {
	data.Tabs = SystemTabs
	data.ActiveTab = "sync"
	data.YieldAttributesText = strings.Join(data.Account.YieldAttributes, "\n")
	raw, _ := json.MarshalIndent(data.Account.Attrs, "", "  ")
	data.Raw = string(raw)
	return withLayout(data.LayoutData, "system-sync-detail", systemHeaderHTML+`
<div class="mb-3">
	<a class="btn btn-outline-secondary btn-sm" href="/system/sync">← Back to Sync Accounts</a>
</div>
<div class="row g-3">
	<div class="col-lg-6">
		<div class="card">
			<div class="card-header"><h2 class="card-title">Sync Account Overview</h2></div>
			<div class="card-body">
				<dl class="row mb-0">
					<dt class="col-sm-4">Name</dt><dd class="col-sm-8"><code>{{.Account.TargetID}}</code></dd>
					<dt class="col-sm-4">UUID</dt><dd class="col-sm-8"><code>{{if .Account.ID}}{{.Account.ID}}{{else}}—{{end}}</code></dd>
					<dt class="col-sm-4">SPN</dt><dd class="col-sm-8"><code>{{if .Account.SPN}}{{.Account.SPN}}{{else}}—{{end}}</code></dd>
					<dt class="col-sm-4">Description</dt><dd class="col-sm-8">{{if .Account.Description}}{{.Account.Description}}{{else}}—{{end}}</dd>
					<dt class="col-sm-4">Sync cookie</dt><dd class="col-sm-8">{{if .Account.HasCookie}}<span class="badge bg-green-lt">Present</span>{{else}}<span class="badge bg-secondary-lt">None (full refresh pending)</span>{{end}}</dd>
					<dt class="col-sm-4">Token sessions</dt><dd class="col-sm-8">{{len .Account.TokenSessions}}</dd>
				</dl>
			</div>
		</div>

		<div class="card mt-3">
			<div class="card-header"><h2 class="card-title">Bearer Token</h2></div>
			<div class="card-body">
				<p class="text-secondary small">Generate a one-time bearer token for the sync daemon. The token is shown once and never stored or logged.</p>
				<form method="post" action="/system/sync/{{path .Account.TargetID}}/token/generate" class="mb-3">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<label class="form-label" for="sync-token-label">Token label</label>
					<div class="input-group">
						<input class="form-control" id="sync-token-label" name="label" placeholder="prod-sync-daemon" maxlength="128" required>
						<button class="btn btn-primary" type="submit">Generate token</button>
					</div>
				</form>
				<form method="post" action="/system/sync/{{path .Account.TargetID}}/token/destroy">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<button class="btn btn-outline-danger btn-sm" type="submit">Destroy (revoke) bearer token</button>
				</form>
			</div>
		</div>

		<div class="card mt-3">
			<div class="card-header"><h2 class="card-title">External Credential Portal</h2></div>
			<div class="card-body">
				<p class="text-secondary small">URL displayed to synced users so they can update credentials on the external IDM portal. Leave blank to clear.</p>
				<form method="post" action="/system/sync/{{path .Account.TargetID}}/credential-portal">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<label class="form-label" for="sync-cred-portal">Portal URL</label>
					<div class="input-group">
						<input class="form-control" id="sync-cred-portal" name="url" type="url" value="{{.Account.CredentialPortal}}" placeholder="https://portal.example.com" maxlength="512">
						<button class="btn btn-primary" type="submit">Save portal URL</button>
					</div>
				</form>
			</div>
		</div>

		<div class="card mt-3">
			<div class="card-header"><h2 class="card-title">Yielded Attributes</h2></div>
			<div class="card-body">
				<p class="text-secondary small">Attributes whose authority is yielded from this sync account to Kanidm and users (one per line). Any attribute omitted returns to sync account authority.</p>
				<form method="post" action="/system/sync/{{path .Account.TargetID}}/yield-attributes">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<label class="form-label" for="sync-yield-attrs">Attributes</label>
					<textarea class="form-control font-monospace mb-2" id="sync-yield-attrs" name="attributes" rows="4" placeholder="mail&#10;ssh_publickey">{{.YieldAttributesText}}</textarea>
					<button class="btn btn-primary" type="submit">Save yielded attributes</button>
				</form>
			</div>
		</div>
	</div>

	<div class="col-lg-6">
		<div class="card">
			<div class="card-header"><h2 class="card-title">Force Full Refresh</h2></div>
			<div class="card-body">
				<p class="text-secondary small">Reset the sync cookie so the next sync operation requests a full refresh from the external provider. Attributes yielded to Kanidm will not be lost.</p>
				<form method="post" action="/system/sync/{{path .Account.TargetID}}/force-refresh">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<button class="btn btn-warning" type="submit">Force refresh (reset sync cookie)</button>
				</form>
			</div>
		</div>

		<div class="card border-danger mt-3">
			<div class="card-header"><h2 class="card-title text-danger">Danger Zone — Irreversible Lifecycle Operations</h2></div>
			<div class="card-body">
				<div class="alert alert-warning" role="alert">
					<strong>Finalise sync account:</strong> Transfers all synchronised entries into Kanidm authority and removes this sync account. <strong>This action CANNOT be undone.</strong> Recreating a sync account for the same external IDM will likely fail due to conflicting entries.
				</div>
				<form method="post" action="/system/sync/{{path .Account.TargetID}}/finalise" class="mb-4">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<input type="hidden" name="uuid" value="{{.Account.ID}}">
					<label class="form-label" for="sync-finalise-confirm">Type <code>{{.Account.TargetID}}</code> to confirm finalisation</label>
					<input class="form-control mb-2" id="sync-finalise-confirm" name="confirmation" autocomplete="off" required>
					<button class="btn btn-outline-danger" type="submit">Finalise sync account</button>
				</form>

				<hr>

				<div class="alert alert-danger" role="alert">
					<strong>Terminate sync account:</strong> Removes this sync account AND <strong>DELETES ALL ENTRIES</strong> that were imported from the external IDM source. <strong>This action CANNOT be undone</strong>, and recreating the sync account may fail until the recycle bin and tombstones are purged.
				</div>
				<form method="post" action="/system/sync/{{path .Account.TargetID}}/terminate">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<input type="hidden" name="uuid" value="{{.Account.ID}}">
					<label class="form-label" for="sync-terminate-confirm">Type <code>{{.Account.TargetID}}</code> to confirm termination</label>
					<input class="form-control mb-2" id="sync-terminate-confirm" name="confirmation" autocomplete="off" required>
					<button class="btn btn-danger" type="submit">Terminate sync account &amp; delete imported entries</button>
				</form>
			</div>
		</div>

		<details class="card mt-3">
			<summary class="card-header"><span class="card-title">Raw Attributes</span></summary>
			<div class="card-body"><pre class="mb-0"><code>{{.Raw}}</code></pre></div>
		</details>
	</div>
</div>`, data)
}
