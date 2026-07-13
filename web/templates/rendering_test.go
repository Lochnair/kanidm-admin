package templates

import (
	"bytes"
	"context"
	"github.com/Lochnair/kanidm-admin/v2/internal/session"
	"github.com/a-h/templ"
	"testing"
)

func assertComponentRenders(t *testing.T, component templ.Component) {
	t.Helper()
	var out bytes.Buffer
	if err := component.Render(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Len() == 0 {
		t.Fatal("component rendered empty output")
	}
}
func testLayout() LayoutData {
	return LayoutData{Title: "test", Session: &session.Session{CSRF: "csrf", Principal: "operator"}}
}
