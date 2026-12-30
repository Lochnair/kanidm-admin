package templates

import (
	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/a-h/templ"
)

type SystemGraphData struct {
	LayoutData
	Tabs        []SystemTab
	ActiveTab   string
	Format      domain.GraphFormat
	Filters     map[string]bool
	DownloadURL string
	Output      string
	NodeCount   int
	EdgeCount   int
}

type SystemIdentifyUserData struct {
	LayoutData
	Tabs       []SystemTab
	ActiveTab  string
	TargetID   string
	People     []domain.Person
	Result     *domain.IdentifyUserResponse
	LastAction domain.IdentifyUserAction
	FormError  string
}

func SystemGraph(data SystemGraphData) templ.Component {
	data.Tabs = SystemTabs
	data.ActiveTab = "graph"
	return withLayout(data.LayoutData, "system-graph", systemHeaderHTML+`
<div class="row g-3">
	<div class="col-lg-4">
		<div class="card">
			<div class="card-header"><h2 class="card-title">Membership Graph Options</h2></div>
			<div class="card-body">
				<p class="text-secondary small">Export a directed membership graph of groups, built-in groups, service accounts, and people using typed Kanidm API endpoints.</p>
				<form method="get" action="/system/graph">
					<div class="mb-3">
						<label class="form-label" for="graph-format">Output format</label>
						<select class="form-select" id="graph-format" name="format">
							<option value="graphviz"{{if eq (printf "%s" .Format) "graphviz"}} selected{{end}}>Graphviz DOT (.dot)</option>
							<option value="mermaid"{{if eq (printf "%s" .Format) "mermaid"}} selected{{end}}>Mermaid (.mmd)</option>
							<option value="mermaid-elk"{{if eq (printf "%s" .Format) "mermaid-elk"}} selected{{end}}>Mermaid ELK (.mmd)</option>
						</select>
					</div>
					<div class="mb-3">
						<label class="form-label">Include object types</label>
						<div class="form-check">
							<input class="form-check-input" type="checkbox" id="filter-group" name="filter" value="group"{{if index .Filters "group"}} checked{{end}}>
							<label class="form-check-label" for="filter-group">Groups (<code>group</code>)</label>
						</div>
						<div class="form-check">
							<input class="form-check-input" type="checkbox" id="filter-builtin-group" name="filter" value="builtin-group"{{if index .Filters "builtin-group"}} checked{{end}}>
							<label class="form-check-label" for="filter-builtin-group">Built-in groups (<code>builtin-group</code>)</label>
						</div>
						<div class="form-check">
							<input class="form-check-input" type="checkbox" id="filter-service-account" name="filter" value="service-account"{{if index .Filters "service-account"}} checked{{end}}>
							<label class="form-check-label" for="filter-service-account">Service accounts (<code>service-account</code>)</label>
						</div>
						<div class="form-check">
							<input class="form-check-input" type="checkbox" id="filter-person" name="filter" value="person"{{if index .Filters "person"}} checked{{end}}>
							<label class="form-check-label" for="filter-person">People (<code>person</code>)</label>
						</div>
						<small class="form-hint">Leaving all unchecked defaults to including all object types.</small>
					</div>
					<div class="d-flex flex-wrap gap-2">
						<button class="btn btn-primary" type="submit">Generate graph</button>
						<a class="btn btn-outline-secondary" href="{{.DownloadURL}}">Download {{.Format.FileExtension}}</a>
					</div>
				</form>
			</div>
		</div>
	</div>

	<div class="col-lg-8">
		<div class="card">
			<div class="card-header d-flex justify-content-between align-items-center">
				<div>
					<h2 class="card-title mb-0">Generated Graph</h2>
				</div>
				<div class="d-flex align-items-center gap-2">
					<span class="badge bg-blue-lt">{{.NodeCount}} nodes</span>
					<span class="badge bg-azure-lt">{{.EdgeCount}} edges</span>
					<button class="btn btn-outline-secondary btn-sm" type="button" data-copy-target="#membership-graph-output">Copy</button>
				</div>
			</div>
			<div class="card-body">
				<textarea class="form-control font-monospace" id="membership-graph-output" rows="20" readonly>{{.Output}}</textarea>
			</div>
		</div>
	</div>
</div>`, data)
}

func SystemIdentifyUser(data SystemIdentifyUserData) templ.Component {
	data.Tabs = SystemTabs
	data.ActiveTab = "identify-user"
	return withLayout(data.LayoutData, "system-identify-user", systemHeaderHTML+`
<div class="row g-3">
	<div class="col-lg-5">
		<div class="card">
			<div class="card-header"><h2 class="card-title">Identify User</h2></div>
			<div class="card-body">
				<p class="text-secondary small">Verify a person's identity out-of-band using Kanidm's mutual TOTP verification protocol (<code>kanidm self identify-user</code>).</p>
				{{if .FormError}}
				<div class="alert alert-danger">{{.FormError}}</div>
				{{end}}
				<form method="post" action="/system/identify-user">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<input type="hidden" name="action" value="start">
					<div class="mb-3">
						<label class="form-label required" for="identify-target">Target person (username, SPN, or UUID)</label>
						<input class="form-control" id="identify-target" name="target_id" value="{{.TargetID}}" list="identify-people-list" placeholder="alice or alice@example.com" required>
						{{if .People}}
						<datalist id="identify-people-list">
							{{range .People}}<option value="{{.Name}}">{{.DisplayName}}</option>{{end}}
						</datalist>
						{{end}}
					</div>
					<button class="btn btn-primary" type="submit">Start verification</button>
				</form>
			</div>
		</div>
	</div>

	<div class="col-lg-7">
		<div class="card">
			<div class="card-header"><h2 class="card-title">Verification Session</h2></div>
			<div class="card-body">
				{{if not .Result}}
				<div class="empty py-4">
					<p class="empty-title">No verification in progress</p>
					<p class="empty-subtitle text-secondary">Enter a target user and click <strong>Start verification</strong> to begin.</p>
				</div>
				{{else}}
					{{if eq (printf "%s" .Result.Kind) "IdentityVerificationUnavailable"}}
					<div class="alert alert-warning mb-0">
						<strong>Identity verification unavailable.</strong> Identity verification is not available for <code>{{.TargetID}}</code> with your current account.
					</div>
					{{else if eq (printf "%s" .Result.Kind) "Success"}}
					<div class="alert alert-success">
						<strong>Verification succeeded!</strong> The code provided by <code>{{.TargetID}}</code> is valid.
					</div>
					<p class="text-secondary small">If the other person also needs to verify your identity, you can display your code below.</p>
					<form method="post" action="/system/identify-user" class="d-inline">
						<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
						<input type="hidden" name="target_id" value="{{.TargetID}}">
						<input type="hidden" name="action" value="display">
						<button class="btn btn-outline-primary" type="submit">Display my code</button>
					</form>
					{{else if eq (printf "%s" .Result.Kind) "CodeFailure"}}
					<div class="alert alert-danger">
						<strong>Verification code invalid.</strong> The code did not match for <code>{{.TargetID}}</code>. Double-check the code with the user; if it remains invalid, they may not be who they claim to be.
					</div>
					<form method="post" action="/system/identify-user" class="mt-3">
						<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
						<input type="hidden" name="target_id" value="{{.TargetID}}">
						<input type="hidden" name="action" value="submit">
						<label class="form-label required" for="identify-totp-retry">Try verification code again</label>
						<div class="input-group mb-2">
							<input class="form-control font-monospace" id="identify-totp-retry" name="totp" inputmode="numeric" autocomplete="one-time-code" placeholder="000000" required>
							<button class="btn btn-primary" type="submit">Submit code</button>
						</div>
					</form>
					{{else if eq (printf "%s" .Result.Kind) "ProvideCode"}}
					<div class="alert alert-info">
						Read this verification code to <code>{{.TargetID}}</code>:
						<div class="display-6 font-monospace mt-2 mb-1">{{.Result.FormattedTOTP}}</div>
						{{if .Result.Step}}<div class="small text-secondary">Rotates every {{.Result.Step}} seconds.</div>{{end}}
					</div>
					<div class="d-flex flex-wrap gap-2 mb-4">
						<form method="post" action="/system/identify-user" class="d-inline">
							<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
							<input type="hidden" name="target_id" value="{{.TargetID}}">
							<input type="hidden" name="action" value="display">
							<button class="btn btn-outline-secondary" type="submit">Refresh code</button>
						</form>
					</div>
					<form method="post" action="/system/identify-user" class="border-top pt-3">
						<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
						<input type="hidden" name="target_id" value="{{.TargetID}}">
						<input type="hidden" name="action" value="submit">
						<label class="form-label" for="identify-totp-after-provide">Now enter the code from <code>{{.TargetID}}</code></label>
						<div class="input-group">
							<input class="form-control font-monospace" id="identify-totp-after-provide" name="totp" inputmode="numeric" autocomplete="one-time-code" placeholder="000000" required>
							<button class="btn btn-primary" type="submit">Verify code</button>
						</div>
					</form>
					{{else if eq (printf "%s" .Result.Kind) "WaitForCode"}}
					<div class="alert alert-info">
						Ask <code>{{.TargetID}}</code> to read their verification code to you, then enter it below.
					</div>
					<form method="post" action="/system/identify-user" class="mb-3">
						<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
						<input type="hidden" name="target_id" value="{{.TargetID}}">
						<input type="hidden" name="action" value="submit">
						<label class="form-label required" for="identify-totp-wait">Code from <code>{{.TargetID}}</code></label>
						<div class="input-group">
							<input class="form-control font-monospace" id="identify-totp-wait" name="totp" inputmode="numeric" autocomplete="one-time-code" placeholder="000000" required>
							<button class="btn btn-primary" type="submit">Verify code</button>
						</div>
					</form>
					<form method="post" action="/system/identify-user" class="d-inline">
						<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
						<input type="hidden" name="target_id" value="{{.TargetID}}">
						<input type="hidden" name="action" value="display">
						<button class="btn btn-outline-secondary btn-sm" type="submit">Display my code instead</button>
					</form>
					{{else if eq (printf "%s" .Result.Kind) "IdentityVerificationAvailable"}}
					<div class="alert alert-info">
						Identity verification is available for <code>{{.TargetID}}</code>. Choose whether to display your code or enter their code.
					</div>
					<div class="mb-3">
						<form method="post" action="/system/identify-user" class="d-inline">
							<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
							<input type="hidden" name="target_id" value="{{.TargetID}}">
							<input type="hidden" name="action" value="display">
							<button class="btn btn-outline-primary" type="submit">Display my code</button>
						</form>
					</div>
					<form method="post" action="/system/identify-user" class="border-top pt-3">
						<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
						<input type="hidden" name="target_id" value="{{.TargetID}}">
						<input type="hidden" name="action" value="submit">
						<label class="form-label" for="identify-totp-avail">Submit code from <code>{{.TargetID}}</code></label>
						<div class="input-group">
							<input class="form-control font-monospace" id="identify-totp-avail" name="totp" inputmode="numeric" autocomplete="one-time-code" placeholder="000000" required>
							<button class="btn btn-primary" type="submit">Verify code</button>
						</div>
					</form>
					{{end}}
				{{end}}
			</div>
		</div>
	</div>
</div>`, data)
}
