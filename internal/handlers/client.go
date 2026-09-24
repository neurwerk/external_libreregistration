package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/toulibre/libreregistration/internal/database"
	"github.com/toulibre/libreregistration/internal/i18n"
	"github.com/toulibre/libreregistration/internal/ical"
	"github.com/toulibre/libreregistration/internal/middleware"
	"github.com/toulibre/libreregistration/internal/models"
	"github.com/toulibre/libreregistration/internal/services"
	"github.com/toulibre/libreregistration/templates/admin"
	"github.com/toulibre/libreregistration/templates/public"
	"golang.org/x/crypto/bcrypt"
)

type clientContextKey struct{}

type ClientHandler struct {
	clients            *database.ClientStore
	events             *database.EventStore
	eventService       *services.EventService
	registrations      *services.RegistrationService
	registrationStore  *database.RegistrationStore
	settings           *services.SettingsService
	uploadDir, baseURL string
}

func NewClientHandler(clients *database.ClientStore, events *database.EventStore, eventService *services.EventService, registrations *services.RegistrationService, registrationStore *database.RegistrationStore, settings *services.SettingsService, uploadDir, baseURL string) *ClientHandler {
	return &ClientHandler{clients, events, eventService, registrations, registrationStore, settings, uploadDir, baseURL}
}

func validLanguage(lang string) bool {
	return lang == "en" || lang == "de" || lang == "nl" || lang == "fr"
}

func (h *ClientHandler) Access(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow, noarchive")
		// Keep origin information for same-origin forms, but never send private
		// client URLs to other sites. no-referrer can produce Origin: null on POST.
		w.Header().Set("Referrer-Policy", "same-origin")
		id := chi.URLParam(r, "clientID")
		if _, err := uuid.Parse(id); err != nil {
			http.NotFound(w, r)
			return
		}
		client, err := h.clients.Get(id)
		if err != nil {
			http.Error(w, "Internal error", 500)
			return
		}
		if client == nil {
			http.NotFound(w, r)
			return
		}
		lang := client.DefaultLanguage
		if c, err := r.Cookie("client_lang_" + id); err == nil && validLanguage(c.Value) {
			lang = c.Value
		}
		if q := r.URL.Query().Get("lang"); validLanguage(q) {
			lang = q
			http.SetCookie(w, &http.Cookie{Name: "client_lang_" + id, Value: q, Path: client.Path(), HttpOnly: true, Secure: strings.HasPrefix(h.baseURL, "https://"), SameSite: http.SameSiteLaxMode, MaxAge: 31536000})
		}
		r = r.WithContext(context.WithValue(i18n.WithLocale(r.Context(), lang), clientContextKey{}, client))
		session := middleware.GetSession(r)
		authorized := session != nil && session.Values["client_id"] == client.ID && session.Values["client_version"] == client.AccessVersion
		message := ""
		if !authorized && r.Method == http.MethodPost && r.FormValue("client_unlock") == "1" {
			password := r.FormValue("password")
			if len(password) <= 72 && bcrypt.CompareHashAndPassword([]byte(client.PasswordHash), []byte(password)) == nil {
				session.Values["client_id"] = client.ID
				session.Values["client_version"] = client.AccessVersion
				if err := session.Save(r, w); err != nil {
					http.Error(w, "Internal error", 500)
					return
				}
				http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/register"), http.StatusSeeOther)
				return
			}
			message = i18n.T(r.Context(), "invite.error")
		}
		if !authorized {
			site, color := h.settings.GetSiteSettings()
			w.WriteHeader(http.StatusUnauthorized)
			public.Invite(site, color, middleware.CSRFTemplateField(r), message).Render(r.Context(), w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func requestClient(r *http.Request) *models.Client {
	return r.Context().Value(clientContextKey{}).(*models.Client)
}

func (h *ClientHandler) Index(w http.ResponseWriter, r *http.Request) {
	c := requestClient(r)
	events, err := h.events.ListByClient(c.ID)
	if err != nil {
		http.Error(w, "Internal error", 500)
		return
	}
	site, color := h.settings.GetSiteSettings()
	public.ClientEvents(c, events, site, color).Render(r.Context(), w)
}

// EventsJSON is available only inside the same password-protected client scope.
func (h *ClientHandler) EventsJSON(w http.ResponseWriter, r *http.Request) {
	events, err := h.events.ListByClient(requestClient(r).ID)
	if err != nil {
		http.Error(w, i18n.T(r.Context(), "error.internal"), http.StatusInternalServerError)
		return
	}
	type entry struct {
		ID          string `json:"id"`
		Title       string `json:"title"`
		Date        string `json:"date"`
		Location    string `json:"location"`
		Description string `json:"description"`
		URL         string `json:"url"`
	}
	result := make([]entry, 0, len(events))
	for _, event := range events {
		result = append(result, entry{event.ID, event.Title, event.EventDate.UTC().Format(time.RFC3339), event.Location, event.Description, h.baseURL + event.Path()})
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(result)
}

func (h *ClientHandler) EventAccess(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		event, err := h.events.GetByID(chi.URLParam(r, "eventID"))
		if err != nil {
			http.Error(w, "Internal error", 500)
			return
		}
		if event == nil || event.ClientID != requestClient(r).ID {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *ClientHandler) Show(w http.ResponseWriter, r *http.Request) {
	event, err := h.eventService.GetByID(chi.URLParam(r, "eventID"))
	if err != nil || event == nil {
		http.NotFound(w, r)
		return
	}
	var regs []models.Registration
	if event.AttendeeListPublic {
		regs, _ = h.registrations.ListByEvent(event.ID)
	}
	site, color := h.settings.GetSiteSettings()
	flashes := middleware.GetFlashes(w, r, "success")
	flash := ""
	if len(flashes) > 0 {
		flash = flashes[0]
	}
	public.Event(event, regs, nil, middleware.CSRFTemplateField(r), site, color, flash, "", "", nil, "", false).Render(r.Context(), w)
}

func (h *ClientHandler) Calendar(w http.ResponseWriter, r *http.Request) {
	events, err := h.events.ListByClient(requestClient(r).ID)
	if err != nil {
		http.Error(w, "Internal error", 500)
		return
	}
	if id := chi.URLParam(r, "eventID"); id != "" {
		event, err := h.events.GetByID(id)
		if err != nil || event == nil {
			http.NotFound(w, r)
			return
		}
		events = []models.Event{*event}
	}
	w.Header().Set("Content-Type", "text/calendar; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="events.ics"`)
	_ = ical.RenderCalendar(w, events, requestClient(r).Name, h.baseURL)
}

func (h *ClientHandler) Media(w http.ResponseWriter, r *http.Request) {
	event, err := h.events.GetByID(chi.URLParam(r, "eventID"))
	if err != nil || event == nil {
		http.NotFound(w, r)
		return
	}
	name := chi.URLParam(r, "file")
	if name == "" || filepath.Base(name) != name || (name != event.ImagePath && name != event.BannerPath) {
		http.NotFound(w, r)
		return
	}
	http.ServeFile(w, r, filepath.Join(h.uploadDir, name))
}

func (h *ClientHandler) Cancel(w http.ResponseWriter, r *http.Request) {
	reg, err := h.registrationStore.GetByCancelToken(chi.URLParam(r, "token"))
	if err != nil || reg == nil {
		http.NotFound(w, r)
		return
	}
	event, err := h.events.GetByID(reg.EventID)
	if err != nil || event == nil || event.ClientID != requestClient(r).ID {
		http.NotFound(w, r)
		return
	}
	site, color := h.settings.GetSiteSettings()
	if r.Method == http.MethodPost {
		if _, err := h.registrations.Cancel(reg.CancelToken); err != nil {
			http.Error(w, "Internal error", 500)
			return
		}
		middleware.SetFlash(w, r, "success", i18n.T(r.Context(), "flash.registration_canceled"))
		http.Redirect(w, r, event.Path(), http.StatusSeeOther)
		return
	}
	public.CancelRegistration(event, site, color, middleware.CSRFTemplateField(r)).Render(r.Context(), w)
}

func (h *ClientHandler) AdminList(w http.ResponseWriter, r *http.Request) {
	clients, err := h.clients.List()
	if err != nil {
		http.Error(w, "Internal error", 500)
		return
	}
	site, color := h.settings.GetSiteSettings()
	admin.Clients(clients, site, color, middleware.GetDisplayName(r)).Render(r.Context(), w)
}

func (h *ClientHandler) AdminForm(w http.ResponseWriter, r *http.Request) {
	c := &models.Client{DefaultLanguage: "en"}
	if id := chi.URLParam(r, "id"); id != "" {
		var err error
		c, err = h.clients.Get(id)
		if err != nil || c == nil {
			http.NotFound(w, r)
			return
		}
	}
	h.renderForm(w, r, c, "")
}

func (h *ClientHandler) renderForm(w http.ResponseWriter, r *http.Request, c *models.Client, message string) {
	site, color := h.settings.GetSiteSettings()
	admin.ClientForm(c, site, color, middleware.GetDisplayName(r), middleware.CSRFTemplateField(r), message).Render(r.Context(), w)
}

func (h *ClientHandler) AdminSave(w http.ResponseWriter, r *http.Request) {
	c := &models.Client{}
	if id := chi.URLParam(r, "id"); id != "" {
		var err error
		c, err = h.clients.Get(id)
		if err != nil || c == nil {
			http.NotFound(w, r)
			return
		}
	}
	c.Name = strings.TrimSpace(r.FormValue("name"))
	c.DefaultLanguage = r.FormValue("default_language")
	password := r.FormValue("password")
	if c.Name == "" || !validLanguage(c.DefaultLanguage) || (c.ID == "" && password == "") || (password != "" && (len(password) < 8 || len(password) > 72)) {
		w.WriteHeader(http.StatusBadRequest)
		h.renderForm(w, r, c, i18n.T(r.Context(), "clients.validation"))
		return
	}
	if err := h.clients.Save(c, password); err != nil {
		http.Error(w, "Internal error", 500)
		return
	}
	http.Redirect(w, r, "/admin/clients", http.StatusSeeOther)
}
