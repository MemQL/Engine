package web

import (
	"bytes"
	"embed"
	"html/template"
	"net/http"
	"path"

	"github.com/MemQL/Engine/component/identity"
)

//go:embed pages static
var files embed.FS

var pages = template.Must(template.ParseFS(files, "pages/*.html"))

// connectPage is what the connect page shows, and what it hands to its script:
// the parameters as they were checked.
type connectPage struct {
	Instance        string
	Assistant       string
	ClientID        string
	Callback        string
	CallbackHost    string
	State           string
	Challenge       string
	ChallengeMethod string
	Resource        string
	SignInHost      string
	Cancel          string
}

// toolPage is the same for the page on which a tool on the person's own computer asks to
// sign in as them.
type toolPage struct {
	Instance        string
	Tool            string
	ClientID        string
	Callback        string
	State           string
	Challenge       string
	ChallengeMethod string
	Cancel          string
}

// waitingPage is a page that says whose instance it is, and nothing else that it
// does not say to everybody, until its script has asked the node for more.
type waitingPage struct {
	Instance string
}

// refusedPage is the page of a request that goes nowhere. Says is what the person
// is told of it, and Reference is the one its line on the log has.
type refusedPage struct {
	Instance  string
	Says      string
	Reference string
}

// render draws a page whole before it answers, so a page that cannot be drawn
// is an error and never half a page.
func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, data any) {
	var body bytes.Buffer
	if err := pages.ExecuteTemplate(&body, name, data); err != nil {
		identity.WriteHTTPError(w, r, s.Logger, http.StatusInternalServerError, "server", "a page could not be drawn",
			"page", name, "error", err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = body.WriteTo(w)
}

// staticTypes are written out: a type looked up by its extension comes from a
// table of the machine the node runs on.
var staticTypes = map[string]string{
	".js":  "text/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8",
}

// handleStatic answers GET /assistant/static/{file}.
func handleStatic(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	body, err := files.ReadFile("static/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", staticTypes[path.Ext(name)])
	_, _ = w.Write(body)
}
