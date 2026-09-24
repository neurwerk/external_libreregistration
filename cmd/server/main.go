package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/sessions"

	"github.com/toulibre/libreregistration/internal/config"
	"github.com/toulibre/libreregistration/internal/database"
	"github.com/toulibre/libreregistration/internal/handlers"
	"github.com/toulibre/libreregistration/internal/i18n"
	"github.com/toulibre/libreregistration/internal/middleware"
	"github.com/toulibre/libreregistration/internal/services"
	"github.com/toulibre/libreregistration/templates/public"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	cfg := config.Load()

	// Application timezone: event dates are stored as UTC instants and parsed
	// from / displayed in this location.
	loc, err := time.LoadLocation(cfg.Timezone)
	if err != nil {
		return fmt.Errorf("invalid APP_TIMEZONE %q: %w", cfg.Timezone, err)
	}
	i18n.SetLocation(loc)

	// Open database
	driver := cfg.DatabaseDriver
	dsn := cfg.DatabasePath
	if driver == "postgres" {
		driver = "pgx"
		dsn = cfg.DatabaseURL
	}

	db, err := database.Open(driver, dsn)
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer db.Close()

	// Run migrations
	if err := database.Migrate(db, loc); err != nil {
		return fmt.Errorf("failed to run migrations: %w", err)
	}

	router, err := newRouter(cfg, db)
	if err != nil {
		return err
	}
	addr := ":" + cfg.Port
	log.Printf("Server starting on %s", addr)
	return http.ListenAndServe(addr, router)
}

func newRouter(cfg *config.Config, db *database.DB) (http.Handler, error) {
	// Initialize stores
	userStore := database.NewUserStore(db)
	eventStore := database.NewEventStore(db)
	registrationStore := database.NewRegistrationStore(db)
	settingStore := database.NewSettingStore(db)
	clientStore := database.NewClientStore(db)

	// Initialize services
	authService := services.NewAuthService(userStore)
	eventService := services.NewEventService(eventStore)
	registrationService := services.NewRegistrationService(registrationStore, eventStore, cfg)
	settingsService := services.NewSettingsService(settingStore)

	// Seed admin user if configured
	if cfg.AdminUsername != "" && cfg.AdminPassword != "" {
		if err := authService.SeedAdmin(cfg.AdminUsername, cfg.AdminPassword); err != nil {
			log.Printf("Warning: could not seed admin user: %v", err)
		}
	}

	// Session store
	sessionStore := sessions.NewCookieStore([]byte(cfg.SessionSecret))
	sessionStore.Options = &sessions.Options{
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   strings.HasPrefix(cfg.BaseURL, "https://"),
		MaxAge:   86400 * 7, // 7 days
	}

	// Ensure upload directory exists
	if err := os.MkdirAll(cfg.UploadDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create upload directory: %w", err)
	}

	// Initialize handlers
	healthHandler := handlers.NewHealthHandler(db)
	authHandler := handlers.NewAuthHandler(authService, registrationService, settingsService, cfg)
	eventHandler := handlers.NewEventHandler(eventService, registrationService, authService, settingsService, cfg.UploadDir, cfg.BaseURL)
	eventHandler.Clients = clientStore
	registrationHandler := handlers.NewRegistrationHandler(registrationService, eventService, authService, settingsService)
	adminHandler := handlers.NewAdminHandler(eventService, registrationService, authService, settingsService, cfg.UploadDir)
	clientHandler := handlers.NewClientHandler(clientStore, eventStore, eventService, registrationService, registrationStore, settingsService, cfg.UploadDir, cfg.BaseURL)

	// Router
	r := chi.NewRouter()

	// Global middleware
	r.Use(middleware.SecurityHeaders)
	r.Use(middleware.Logging)
	r.Use(middleware.MethodOverride)
	r.Use(middleware.Session(sessionStore))
	r.Use(middleware.Locale)
	r.Use(middleware.CSRF([]byte(cfg.CSRFKey), cfg.BaseURL))
	r.Use(middleware.InjectCSRFField)
	r.Use(middleware.LoadUser)

	// Custom 404
	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		siteName, accentColor := settingsService.GetSiteSettings()
		w.WriteHeader(http.StatusNotFound)
		public.NotFound(siteName, accentColor).Render(r.Context(), w)
	})

	// Health check
	r.Get("/healthz", healthHandler.Healthz)

	// Static files
	staticFS := http.Dir("static")
	r.Handle("/static/*", http.StripPrefix("/static/", http.FileServer(staticFS)))

	// The company event service has no public directory.
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
	})
	r.Route("/clients/{clientID}", func(r chi.Router) {
		r.Use(clientHandler.Access)
		r.Get("/", clientHandler.Index)
		r.Post("/", clientHandler.Index)
		r.Get("/events.ics", clientHandler.Calendar)
		r.Post("/events.ics", clientHandler.Calendar)
		r.Get("/events.json", clientHandler.EventsJSON)
		r.Post("/events.json", clientHandler.EventsJSON)
		r.Get("/cancel/{token}", clientHandler.Cancel)
		r.Post("/cancel/{token}", clientHandler.Cancel)
		r.Route("/{eventID}", func(r chi.Router) {
			r.Use(clientHandler.EventAccess)
			r.Get("/", clientHandler.Show)
			r.Post("/", clientHandler.Show)
			r.Post("/register", registrationHandler.Register)
			r.Get("/ical", clientHandler.Calendar)
			r.Post("/ical", clientHandler.Calendar)
			r.Get("/media/{file}", clientHandler.Media)
		})
	})

	// Logout (any authenticated user)
	r.Group(func(r chi.Router) {
		r.Use(middleware.RequireAuth)
		r.Post("/logout", authHandler.Logout)
	})

	// Admin routes
	r.Route("/admin", func(r chi.Router) {
		r.Get("/login", authHandler.LoginForm)
		r.Post("/login", authHandler.Login)

		// Admin-only management.
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireAuth)
			r.Use(middleware.RequireAdmin)

			r.Handle("/uploads/*", http.StripPrefix("/admin/uploads/", http.FileServer(http.Dir(cfg.UploadDir))))
			r.Get("/clients", clientHandler.AdminList)
			r.Get("/clients/new", clientHandler.AdminForm)
			r.Post("/clients", clientHandler.AdminSave)
			r.Get("/clients/{id}/edit", clientHandler.AdminForm)
			r.Post("/clients/{id}", clientHandler.AdminSave)

			r.Get("/", adminHandler.Dashboard)
			r.Get("/password", adminHandler.PasswordForm)
			r.Put("/password", adminHandler.ChangePassword)

			// Event management
			r.Get("/events", eventHandler.List)
			r.Get("/events/new", eventHandler.NewForm)
			r.Post("/events", eventHandler.Create)
			r.Get("/events/{id}/edit", eventHandler.EditForm)
			r.Put("/events/{id}", eventHandler.Update)
			r.Delete("/events/{id}", eventHandler.Delete)
			r.Post("/events/{id}/clone", eventHandler.Clone)
			r.Get("/events/{id}/attendees", adminHandler.Attendees)
			r.Get("/events/{id}/attendees/csv", adminHandler.AttendeesCSV)
			r.Delete("/events/{id}/attendees/{regID}", adminHandler.DeleteAttendee)

			// Settings (admin only)
			r.Group(func(r chi.Router) {
				r.Use(middleware.RequireAdmin)
				r.Get("/settings", adminHandler.Settings)
				r.Put("/settings", adminHandler.UpdateSettings)
			})
		})
	})

	return r, nil
}
