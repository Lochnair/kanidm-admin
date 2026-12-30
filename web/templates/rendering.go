package templates

import (
	"context"
	"html/template"
	"io"
	"net/url"
	"strings"

	"github.com/a-h/templ"
)

var templateFuncs = template.FuncMap{
	"path": url.PathEscape,
	"join": strings.Join,
}

func htmlComponent(name, source string, data any) templ.Component {
	return templ.ComponentFunc(func(_ context.Context, w io.Writer) error {
		t, err := template.New(name).Funcs(templateFuncs).Funcs(oauth2TemplateFuncs).Funcs(serviceAccountTemplateFuncs).Funcs(sshKeyTemplateFuncs).Funcs(unixTemplateFuncs).Funcs(systemTemplateFuncs).Parse(source)
		if err != nil {
			return err
		}
		return t.Execute(w, data)
	})
}

func withLayout(layout LayoutData, name, source string, data any) templ.Component {
	child := htmlComponent(name, source, data)
	return templ.ComponentFunc(func(ctx context.Context, w io.Writer) error {
		return Layout(layout).Render(templ.WithChildren(ctx, child), w)
	})
}
