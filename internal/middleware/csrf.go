package middleware

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/gorilla/csrf"
)

func CSRF(key []byte, baseURL string) func(http.Handler) http.Handler {
	secure := strings.HasPrefix(baseURL, "https://")

	opts := []csrf.Option{
		csrf.Secure(secure),
		csrf.Path("/"),
		csrf.FieldName("csrf_token"),
	}

	// gorilla/csrf expects host[:port], not a full URL, in TrustedOrigins.
	// Trust the public host from BASE_URL when a reverse proxy rewrites Host.
	if parsed, err := url.Parse(baseURL); err == nil && parsed.Host != "" {
		opts = append(opts, csrf.TrustedOrigins([]string{parsed.Host}))
	}

	protect := csrf.Protect(key, opts...)

	if !secure {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				protect(next).ServeHTTP(w, csrf.PlaintextHTTPRequest(r))
			})
		}
	}

	return protect
}

const CSRFFieldKey contextKey = "csrf_field"

// InjectCSRFField stores the CSRF hidden input in context so templates can use it without *http.Request.
func InjectCSRFField(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), CSRFFieldKey, string(csrf.TemplateField(r)))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func CSRFToken(r *http.Request) string {
	return csrf.Token(r)
}

func CSRFTemplateField(r *http.Request) string {
	return string(csrf.TemplateField(r))
}
