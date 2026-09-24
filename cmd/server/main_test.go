package main

import (
	"html"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/toulibre/libreregistration/internal/config"
	"github.com/toulibre/libreregistration/internal/database"
	"github.com/toulibre/libreregistration/internal/models"
	"github.com/toulibre/libreregistration/internal/services"
)

type browser struct {
	t       *testing.T
	handler http.Handler
	jar     http.CookieJar
	csrf    string
}

func newBrowser(t *testing.T, handler http.Handler) *browser {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &browser{t: t, handler: handler, jar: jar}
}

var csrfPattern = regexp.MustCompile(`name="csrf_token"[^>]*value="([^"]+)"`)

func (b *browser) request(method, path string, form url.Values, want int) *httptest.ResponseRecorder {
	b.t.Helper()
	if form == nil {
		form = url.Values{}
	}
	if method != "GET" && b.csrf != "" {
		form.Set("csrf_token", b.csrf)
	}
	req := httptest.NewRequest(method, "http://example.com"+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://example.com")
	req.Header.Set("Accept-Language", "fr")
	for _, cookie := range b.jar.Cookies(req.URL) {
		req.AddCookie(cookie)
	}
	res := httptest.NewRecorder()
	b.handler.ServeHTTP(res, req)
	b.jar.SetCookies(req.URL, res.Result().Cookies())
	if match := csrfPattern.FindStringSubmatch(res.Body.String()); len(match) == 2 {
		b.csrf = html.UnescapeString(match[1])
	}
	if res.Code != want {
		b.t.Fatalf("%s %s: got %d want %d; %s", method, path, res.Code, want, res.Body.String())
	}
	return res
}

func TestPrivateClientWorkflow(t *testing.T) {
	db, err := database.Open("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := database.Migrate(db, time.UTC); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{BaseURL: "http://example.com", UploadDir: t.TempDir(), AdminUsername: "admin", AdminPassword: "admin-password", SessionSecret: strings.Repeat("s", 32), CSRFKey: strings.Repeat("c", 32)}
	router, err := newRouter(cfg, db)
	if err != nil {
		t.Fatal(err)
	}
	admin := newBrowser(t, router)
	admin.request("GET", "/admin/login", nil, 200)
	admin.request("POST", "/admin/login", url.Values{"username": {"admin"}, "password": {"admin-password"}}, 302)
	admin.request("GET", "/admin/clients/new", nil, 200)
	admin.request("POST", "/admin/clients", url.Values{"name": {"Private Client A"}, "password": {"client-password"}, "default_language": {"de"}}, 303)
	admin.request("POST", "/admin/clients", url.Values{"name": {"Private Client B"}, "password": {"other-password"}, "default_language": {"nl"}}, 303)
	store := database.NewClientStore(db)
	clients, err := store.List()
	if err != nil || len(clients) != 2 {
		t.Fatalf("clients: %v %v", clients, err)
	}
	a, b := clients[0], clients[1]
	admin.request("GET", "/admin/events/new?client_id="+a.ID, nil, 200)
	admin.request("POST", "/admin/events", url.Values{"title": {"Private training A"}, "client_id": {a.ID}, "event_date": {"2030-01-01T10:00"}, "registration_open": {"true"}}, 302)
	admin.request("POST", "/admin/events", url.Values{"title": {"Private training B"}, "client_id": {b.ID}, "event_date": {"2030-01-01T10:00"}, "registration_open": {"true"}}, 302)
	events := database.NewEventStore(db)
	ae, err := events.ListByClient(a.ID)
	if err != nil || len(ae) != 1 {
		t.Fatalf("events A: %v %v", ae, err)
	}
	be, err := events.ListByClient(b.ID)
	if err != nil || len(be) != 1 {
		t.Fatalf("events B: %v %v", be, err)
	}
	event := ae[0]
	event.ImagePath = "training.png"
	if err := os.WriteFile(filepath.Join(cfg.UploadDir, event.ImagePath), []byte("private image"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := events.Update(&event); err != nil {
		t.Fatal(err)
	}
	visitor := newBrowser(t, router)
	if res := visitor.request("GET", "/", nil, 200); res.Body.Len() != 0 {
		t.Fatal("homepage is not empty")
	}
	for _, path := range []string{"/clients", "/clients/", "/events.json", "/events.ics", "/events/past.ics", "/event/" + event.Slug, "/register", "/account", "/uploads/training.png"} {
		visitor.request("GET", path, nil, 404)
	}
	for _, path := range []string{a.Path(), event.Path(), event.Path() + "/ical", a.Path() + "events.ics", a.Path() + "events.json", event.Path() + "/media/training.png"} {
		res := visitor.request("GET", path, nil, 401)
		if !strings.Contains(res.Body.String(), "Nur auf Einladung") || strings.Contains(res.Body.String(), a.Name) || strings.Contains(res.Body.String(), event.Title) {
			t.Fatalf("invite page leaks data or ignores client language: %s", res.Body.String())
		}
		if res.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatal("private cache policy missing")
		}
		if res.Header().Get("Referrer-Policy") != "same-origin" {
			t.Fatal("private forms must preserve same-origin CSRF metadata without leaking URLs cross-origin")
		}
	}
	visitor.request("POST", event.Path(), url.Values{"client_unlock": {"1"}, "password": {"wrong"}}, 401)
	visitor.request("POST", event.Path(), url.Values{"client_unlock": {"1"}, "password": {"client-password"}}, 303)
	res := visitor.request("GET", event.Path(), nil, 200)
	if !strings.Contains(res.Body.String(), event.Title) {
		t.Fatal("event missing after unlock")
	}
	res = visitor.request("GET", a.Path(), nil, 200)
	if !strings.Contains(res.Body.String(), event.Title) || strings.Contains(res.Body.String(), be[0].Title) {
		t.Fatal("client event isolation failed")
	}
	visitor.request("GET", b.Path(), nil, 401)
	res = visitor.request("GET", a.Path()+"events.json", nil, 200)
	if !strings.Contains(res.Body.String(), event.Title) || strings.Contains(res.Body.String(), be[0].Title) {
		t.Fatal("JSON feed is not client-scoped")
	}
	visitor.request("GET", a.Path()+be[0].ID, nil, 404)
	visitor.request("GET", a.Path()+be[0].ID+"/ical", nil, 404)
	visitor.request("GET", a.Path()+be[0].ID+"/media/training.png", nil, 404)
	visitor.request("POST", a.Path()+be[0].ID+"/register", url.Values{"name": {"Guest"}, "email": {"guest@example.com"}}, 404)
	res = visitor.request("GET", event.Path()+"/ical", nil, 200)
	if !strings.Contains(res.Body.String(), "URL:http://example.com"+event.Path()) {
		t.Fatal("calendar UUID URL missing")
	}
	visitor.request("GET", event.Path()+"/media/training.png", nil, 200)
	visitor.request("GET", event.Path()+"/media/other.png", nil, 404)
	for _, language := range []string{"en", "de", "nl", "fr"} {
		res = visitor.request("GET", event.Path()+"?lang="+language, nil, 200)
		if !strings.Contains(res.Body.String(), `lang="`+language+`"`) {
			t.Fatalf("language %s missing", language)
		}
	}
	visitor.request("GET", event.Path(), nil, 200)
	for _, form := range []url.Values{{"name": {""}, "email": {"guest@example.com"}}, {"name": {"  "}, "email": {"guest@example.com"}}, {"name": {"Guest"}, "email": {""}}, {"name": {"Guest"}, "email": {"invalid"}}} {
		visitor.request("POST", event.Path()+"/register", form, 400)
	}
	visitor.request("POST", event.Path()+"/register", url.Values{"name": {"Guest"}, "email": {"guest@example.com"}}, 303)
	regs := database.NewRegistrationStore(db)
	list, err := regs.ListByEvent(event.ID)
	if err != nil || len(list) != 1 || list[0].Email != "guest@example.com" || list[0].UserID != nil {
		t.Fatalf("registration: %v %v", list, err)
	}
	cancelPath := a.Path() + "cancel/" + list[0].CancelToken
	stranger := newBrowser(t, router)
	stranger.request("GET", cancelPath, nil, 401)
	visitor.request("GET", cancelPath, nil, 200)
	list, _ = regs.ListByEvent(event.ID)
	if len(list) != 1 {
		t.Fatal("GET canceled registration")
	}
	visitor.request("POST", cancelPath, nil, 303)
	list, _ = regs.ListByEvent(event.ID)
	if len(list) != 0 {
		t.Fatal("POST did not cancel")
	}
	admin.request("GET", "/admin/clients/"+a.ID+"/edit", nil, 200)
	admin.request("POST", "/admin/clients/"+a.ID, url.Values{"name": {a.Name}, "default_language": {"de"}, "password": {"new-password"}}, 303)
	visitor.request("GET", event.Path(), nil, 401)
	visitor.request("POST", event.Path(), url.Values{"client_unlock": {"1"}, "password": {"client-password"}}, 401)
	visitor.request("POST", event.Path(), url.Values{"client_unlock": {"1"}, "password": {"new-password"}}, 303)
	visitor.request("GET", event.Path(), nil, 200)
	// Knowing a client password never grants administration rights.
	visitor.request("GET", "/admin/clients", nil, 302)
	visitor.request("POST", "/admin/clients", url.Values{"name": {"unauthorized"}}, 302)
	// Legacy non-admin accounts cannot log in, even if they exist in the database.
	auth := services.NewAuthService(database.NewUserStore(db))
	if err := auth.CreateUser("manager", "Manager", "", "", "manager-password", models.RoleManager); err != nil {
		t.Fatal(err)
	}
	stranger.request("GET", "/admin/login", nil, 200)
	stranger.request("POST", "/admin/login", url.Values{"username": {"manager"}, "password": {"manager-password"}}, 401)
	// Password submissions without CSRF are rejected before the gate.
	noCSRF := newBrowser(t, router)
	noCSRF.request("POST", a.Path(), url.Values{"client_unlock": {"1"}, "password": {"new-password"}}, 403)
	// Editing the client's language with a blank password preserves access.
	admin.request("POST", "/admin/clients/"+a.ID, url.Values{"name": {a.Name}, "default_language": {"nl"}}, 303)
	visitor.request("GET", event.Path(), nil, 200)
	freshVisitor := newBrowser(t, router)
	res = freshVisitor.request("GET", a.Path(), nil, 401)
	if !strings.Contains(res.Body.String(), "Alleen op uitnodiging") {
		t.Fatal("updated client default language not applied")
	}
	admin.request("POST", "/admin/events/"+event.ID+"/clone", nil, 302)
	clones, err := events.ListByClient(a.ID)
	if err != nil || len(clones) != 2 || clones[0].ID == clones[1].ID {
		t.Fatalf("clone did not retain client with a unique event ID: %v %v", clones, err)
	}
}
