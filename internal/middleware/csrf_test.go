package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCSRFSecureProxyForms(t *testing.T) {
	for _, tc := range []struct {
		name, host, origin, referer string
		omitToken                   bool
		want                        int
	}{
		{"public host", "events.example.com", "https://events.example.com", "", false, 204},
		{"proxy host", "www-events:8080", "https://events.example.com", "", false, 204},
		{"referer fallback", "www-events:8080", "", "https://events.example.com/clients/example/event", false, 204},
		{"foreign origin", "www-events:8080", "https://other.example.com", "", false, 403},
		{"opaque origin", "events.example.com", "null", "", false, 403},
		{"foreign referer", "www-events:8080", "", "https://other.example.com/", false, 403},
		{"missing token", "www-events:8080", "https://events.example.com", "", true, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var token string
			handler := CSRF([]byte(strings.Repeat("k", 32)), "https://events.example.com")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				token = CSRFToken(r)
				w.WriteHeader(http.StatusNoContent)
			}))
			// Model TLS termination at the proxy: the application receives HTTP.
			get := httptest.NewRequest(http.MethodGet, "http://"+tc.host+"/clients/example/event", nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, get)
			post := httptest.NewRequest(http.MethodPost, "http://"+tc.host+"/clients/example/event", nil)
			for _, cookie := range response.Result().Cookies() {
				post.AddCookie(cookie)
			}
			post.Header.Set("Origin", tc.origin)
			post.Header.Set("Referer", tc.referer)
			if !tc.omitToken {
				post.Header.Set("X-CSRF-Token", token)
			}
			response = httptest.NewRecorder()
			handler.ServeHTTP(response, post)
			if response.Code != tc.want {
				t.Fatalf("got %d, want %d: %s", response.Code, tc.want, response.Body.String())
			}
		})
	}
}
