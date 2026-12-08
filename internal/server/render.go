package server

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"

	"github.com/a-h/templ"

	"github.com/selgesel/miniid/internal/store"
	"github.com/selgesel/miniid/internal/ui/assets"
	"github.com/selgesel/miniid/internal/ui/views"
)

// pageData is what a handler hands to render: the common page fields plus
// the page's own data.
type pageData struct {
	Title  string
	Realm  *store.Realm // set on realm-facing pages for branding
	CSRF   string
	Error  string
	Notice string
	Admin  *store.User // the signed-in administrator, on admin pages
	Data   any
}

// pages maps a page name to its component. Each checks the type of its data,
// so a handler passing the wrong data fails with an error, not a panic.
var pages = map[string]func(views.Page, any) (templ.Component, bool){
	"login": func(p views.Page, d any) (templ.Component, bool) {
		f, ok := d.(loginForm)
		return views.Login(p, f), ok
	},
	"account": func(p views.Page, d any) (templ.Component, bool) {
		u, ok := d.(*store.User)
		return views.Account(p, u), ok
	},
	"logout": func(p views.Page, d any) (templ.Component, bool) {
		v, ok := d.(views.LogoutView)
		return views.Logout(p, v), ok
	},
	"logged_out": func(p views.Page, _ any) (templ.Component, bool) { return views.LoggedOut(p), true },
	"error":      func(p views.Page, _ any) (templ.Component, bool) { return views.Error(p), true },
	"admin_users": func(p views.Page, d any) (templ.Component, bool) {
		v, ok := d.(views.AdminUsers)
		return views.AdminUserList(p, v), ok
	},
	"admin_user": func(p views.Page, d any) (templ.Component, bool) {
		v, ok := d.(views.UserForm)
		return views.AdminUser(p, v), ok
	},
	"admin_clients": func(p views.Page, d any) (templ.Component, bool) {
		v, ok := d.(views.AdminClients)
		return views.AdminClientList(p, v), ok
	},
	"admin_client": func(p views.Page, d any) (templ.Component, bool) {
		v, ok := d.(views.ClientForm)
		return views.AdminClient(p, v), ok
	},
	"admin_settings": func(p views.Page, d any) (templ.Component, bool) {
		v, ok := d.(views.SettingsForm)
		return views.AdminSettings(p, v), ok
	},
}

// pageCSP is the policy for every HTML page. Scripts may come from miniid
// itself or be inline with the per-response nonce (templ adds it to its
// script elements); the realm's custom <style> element applies only with
// the same nonce. Markup injected into a page cannot run scripts.
// (No form-action: the login and logout forms end in redirects to
// registered client URLs, which form-action would block.)
func pageCSP(nonce string) string {
	return "default-src 'self'; script-src 'self' 'nonce-" + nonce + "'; style-src 'self' 'nonce-" + nonce + "'; img-src * data:; " +
		"object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
}

func newNonce() string {
	b := make([]byte, 18)
	rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, page string, d pageData) {
	build, ok := pages[page]
	if !ok {
		s.serverError(w, r, fmt.Errorf("unknown page %q", page))
		return
	}
	c, ok := build(views.Page{Title: d.Title, Realm: d.Realm, CSRF: d.CSRF, Error: d.Error, Notice: d.Notice, Admin: d.Admin}, d.Data)
	if !ok {
		s.serverError(w, r, fmt.Errorf("page %q got data of type %T", page, d.Data))
		return
	}
	nonce := newNonce()
	// Render fully before writing, so a failure becomes a clean 500.
	var buf bytes.Buffer
	if err := c.Render(templ.WithNonce(r.Context(), nonce), &buf); err != nil {
		s.serverError(w, r, fmt.Errorf("render %s: %w", page, err))
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", pageCSP(nonce))
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

// assetHandler serves the embedded stylesheet. Its URL carries a content
// hash (?v=), so it can be cached for long.
func assetHandler() http.Handler {
	files := http.StripPrefix("/assets/", http.FileServerFS(assets.FS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r) // no directory listings
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		files.ServeHTTP(w, r)
	})
}
