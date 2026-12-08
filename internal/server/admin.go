package server

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/selgesel/miniid/internal/store"
	"github.com/selgesel/miniid/internal/ui/views"
)

// Realm admin pages, on the HTTP port under /realms/{realm}/admin. A user
// with the admin flag manages their own realm here: its users, clients and
// settings. Nothing here reaches another realm; creating and deleting realms
// stays with the CLI.
//
// Every request needs a session in the realm, the admin flag, and a sign-in
// no older than adminReauth; every POST also needs the session's CSRF token.
// The new-user and new-client forms are the lists with ?new, so no username
// or client ID can collide with them. Pages are plain forms; actions answer with a redirect (POST/redirect/GET),
// except when showing a new client secret, which is shown once and never
// put in a URL.

// adminReauth is how long after signing in an administrator may use the
// admin pages before signing in again.
var adminReauth = time.Hour

type adminReq struct {
	realm *store.Realm
	sess  *store.Session
	user  *store.User
}

type adminHandler func(w http.ResponseWriter, r *http.Request, a *adminReq)

func (s *Server) adminRoutes(mux *http.ServeMux) {
	const p = "/realms/{realm}/admin"
	route := func(pattern string, h adminHandler) { mux.HandleFunc(pattern, s.realm(s.admin(h))) }
	route("GET "+p, func(w http.ResponseWriter, r *http.Request, a *adminReq) {
		http.Redirect(w, r, views.AdminURL(a.realm, "/users"), http.StatusFound)
	})
	route("GET "+p+"/{$}", func(w http.ResponseWriter, r *http.Request, a *adminReq) {
		http.Redirect(w, r, views.AdminURL(a.realm, "/users"), http.StatusFound)
	})
	route("GET "+p+"/users", s.adminUsers)
	route("POST "+p+"/users", s.adminCreateUser)
	route("GET "+p+"/users/{user}", s.adminUser)
	route("POST "+p+"/users/{user}", s.adminUpdateUser)
	route("POST "+p+"/users/{user}/password", s.adminSetPassword)
	route("POST "+p+"/users/{user}/logout", s.adminLogoutUser)
	route("POST "+p+"/users/{user}/delete", s.adminDeleteUser)
	route("GET "+p+"/clients", s.adminClients)
	route("POST "+p+"/clients", s.adminCreateClient)
	route("GET "+p+"/clients/{client}", s.adminClient)
	route("POST "+p+"/clients/{client}", s.adminUpdateClient)
	route("POST "+p+"/clients/{client}/secret", s.adminRotateSecret)
	route("POST "+p+"/clients/{client}/delete", s.adminDeleteClient)
	route("GET "+p+"/settings", s.adminSettings)
	route("POST "+p+"/settings", s.adminUpdateSettings)
	route("POST "+p+"/settings/rotate-key", s.adminRotateKey)
}

// admin checks the session, the admin flag, the sign-in age and, for POST,
// the CSRF token.
func (s *Server) admin(h adminHandler) realmHandler {
	return func(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
		sess, user := s.currentSession(r, realm)
		reauth := sess != nil && time.Since(sess.AuthTime) > adminReauth
		if sess == nil || reauth {
			if reauth {
				note(r, "reason", "sign-in older than "+adminReauth.String())
			}
			back := r.URL.RequestURI() // keeps ?new
			if r.Method != http.MethodGet {
				back = views.AdminURL(realm, "")
			}
			http.Redirect(w, r, loginURL(realm, back), http.StatusSeeOther)
			return
		}
		note(r, "user", user.Username)
		if !user.IsAdmin {
			s.errorPage(w, r, http.StatusForbidden, realm, "You are not an administrator of this realm.")
			return
		}
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				s.errorPage(w, r, http.StatusBadRequest, realm, "Malformed request.")
				return
			}
			if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(sess.CSRF)) != 1 {
				s.errorPage(w, r, http.StatusForbidden, realm, "Your form expired. Go back, reload the page and try again.")
				return
			}
		}
		h(w, r, &adminReq{realm: realm, sess: sess, user: user})
	}
}

// adminNotices are the messages a redirect after an action can ask for
// (?done=...). Only these fixed texts are shown, never text from the URL.
var adminNotices = map[string]string{
	"user-created":   "User created.",
	"user-saved":     "User saved.",
	"user-deleted":   "User deleted.",
	"password-set":   "Password set. The user was signed out everywhere.",
	"user-signedout": "The user was signed out everywhere.",
	"client-saved":   "Client saved.",
	"client-deleted": "Client deleted.",
	"settings-saved": "Settings saved.",
	"key-rotated":    "A new signing key is active.",
}

func (s *Server) adminPage(w http.ResponseWriter, r *http.Request, a *adminReq, status int, page, title, errMsg string, data any) {
	if errMsg != "" {
		note(r, "error", errMsg)
	}
	s.render(w, r, status, page, pageData{Title: title, Realm: a.realm, CSRF: a.sess.CSRF, Admin: a.user,
		Error: errMsg, Notice: adminNotices[r.URL.Query().Get("done")], Data: data})
}

func done(w http.ResponseWriter, r *http.Request, path, what string) {
	http.Redirect(w, r, path+"?done="+what, http.StatusSeeOther)
}

// audit logs a change an administrator made.
func (s *Server) audit(a *adminReq, action string, kv ...any) {
	s.log.Info("admin: "+action, append([]any{"realm", a.realm.Name, "admin", a.user.Username}, kv...)...)
}

// ---- users ----

func (s *Server) adminUsers(w http.ResponseWriter, r *http.Request, a *adminReq) {
	if r.URL.Query().Has("new") {
		s.adminNewUser(w, r, a)
		return
	}
	users, err := s.store.ListUsers(r.Context(), a.realm.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.adminPage(w, r, a, http.StatusOK, "admin_users", "Users", "", views.AdminUsers{Users: users})
}

func (s *Server) adminNewUser(w http.ResponseWriter, r *http.Request, a *adminReq) {
	s.adminPage(w, r, a, http.StatusOK, "admin_user", "New user", "", views.UserForm{User: &store.User{}, New: true})
}

// userFromForm copies the profile fields of the form into u.
func userFromForm(r *http.Request, u *store.User) {
	u.Username = strings.TrimSpace(r.PostFormValue("username"))
	u.Email = strings.TrimSpace(r.PostFormValue("email"))
	u.EmailVerified = r.PostFormValue("email_verified") == "1"
	u.FirstName = strings.TrimSpace(r.PostFormValue("first_name"))
	u.LastName = strings.TrimSpace(r.PostFormValue("last_name"))
	u.Groups = strings.Split(r.PostFormValue("groups"), ",")
	u.IsAdmin = r.PostFormValue("is_admin") == "1"
	u.Disabled = r.PostFormValue("disabled") == "1"
}

func userError(err error) string {
	switch {
	case errors.Is(err, store.ErrConflict):
		return "A user with this username already exists."
	default:
		return capitalize(err.Error())
	}
}

func (s *Server) adminCreateUser(w http.ResponseWriter, r *http.Request, a *adminReq) {
	u := &store.User{RealmID: a.realm.ID}
	userFromForm(r, u)
	if err := s.store.CreateUser(r.Context(), u, r.PostFormValue("password")); err != nil {
		s.adminPage(w, r, a, http.StatusBadRequest, "admin_user", "New user", userError(err), views.UserForm{User: u, New: true})
		return
	}
	s.audit(a, "user created", "user", u.Username, "is_admin", u.IsAdmin)
	done(w, r, views.UserPath(a.realm, u), "user-created")
}

func (s *Server) adminFindUser(w http.ResponseWriter, r *http.Request, a *adminReq) *store.User {
	u, err := s.store.UserByUsername(r.Context(), a.realm.ID, r.PathValue("user"))
	if errors.Is(err, store.ErrNotFound) {
		note(r, "target", r.PathValue("user"))
		s.errorPage(w, r, http.StatusNotFound, a.realm, "No such user.")
		return nil
	} else if err != nil {
		s.serverError(w, r, err)
		return nil
	}
	return u
}

func (s *Server) adminUser(w http.ResponseWriter, r *http.Request, a *adminReq) {
	if u := s.adminFindUser(w, r, a); u != nil {
		s.adminPage(w, r, a, http.StatusOK, "admin_user", u.Username, "", views.UserForm{User: u, Self: u.ID == a.user.ID})
	}
}

func (s *Server) adminUpdateUser(w http.ResponseWriter, r *http.Request, a *adminReq) {
	u := s.adminFindUser(w, r, a)
	if u == nil {
		return
	}
	self := u.ID == a.user.ID
	before := *u
	userFromForm(r, u)
	form := views.UserForm{User: u, Self: self}
	if self {
		// The admin and disabled boxes are not sent for yourself (they are
		// disabled in the form); you cannot lock yourself out.
		u.IsAdmin, u.Disabled = true, false
		if a.realm.LoginWith == store.LoginEmail && (u.Email == "" || !u.EmailVerified) {
			s.adminPage(w, r, a, http.StatusBadRequest, "admin_user", before.Username,
				"This realm signs in by email: your own address must stay set and verified.", form)
			return
		}
	}
	if err := s.store.UpdateUser(r.Context(), u); err != nil {
		s.adminPage(w, r, a, http.StatusBadRequest, "admin_user", before.Username, userError(err), form)
		return
	}
	s.audit(a, "user updated", "user", u.Username, "is_admin", u.IsAdmin, "disabled", u.Disabled)
	done(w, r, views.UserPath(a.realm, u), "user-saved")
}

func (s *Server) adminSetPassword(w http.ResponseWriter, r *http.Request, a *adminReq) {
	u := s.adminFindUser(w, r, a)
	if u == nil {
		return
	}
	if err := s.store.SetPassword(r.Context(), u, r.PostFormValue("password")); err != nil {
		s.adminPage(w, r, a, http.StatusBadRequest, "admin_user", u.Username, capitalize(err.Error()),
			views.UserForm{User: u, Self: u.ID == a.user.ID})
		return
	}
	s.audit(a, "password set", "user", u.Username)
	if u.ID == a.user.ID {
		// SetPassword ended every session, this one included.
		s.restartSession(w, r, a)
	}
	done(w, r, views.UserPath(a.realm, u), "password-set")
}

// restartSession gives administrators who signed themselves out (by
// changing their own password) a fresh session.
func (s *Server) restartSession(w http.ResponseWriter, r *http.Request, a *adminReq) {
	token, ns, err := s.store.CreateSession(r.Context(), a.realm, a.user.ID)
	if err == nil {
		s.setSessionCookie(w, a.realm, token, int(ns.ExpiresAt.Sub(ns.AuthTime).Seconds()))
	}
}

func (s *Server) adminLogoutUser(w http.ResponseWriter, r *http.Request, a *adminReq) {
	u := s.adminFindUser(w, r, a)
	if u == nil {
		return
	}
	if err := s.store.RevokeUser(r.Context(), u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(a, "user signed out", "user", u.Username)
	if u.ID == a.user.ID {
		http.Redirect(w, r, loginURL(a.realm, views.AdminURL(a.realm, "")), http.StatusSeeOther)
		return
	}
	done(w, r, views.UserPath(a.realm, u), "user-signedout")
}

func (s *Server) adminDeleteUser(w http.ResponseWriter, r *http.Request, a *adminReq) {
	u := s.adminFindUser(w, r, a)
	if u == nil {
		return
	}
	if u.ID == a.user.ID {
		s.adminPage(w, r, a, http.StatusBadRequest, "admin_user", u.Username, "You cannot delete yourself.", views.UserForm{User: u, Self: true})
		return
	}
	if err := s.store.DeleteUser(r.Context(), a.realm.ID, u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(a, "user deleted", "user", u.Username)
	done(w, r, views.AdminURL(a.realm, "/users"), "user-deleted")
}

// ---- clients ----

func (s *Server) adminClients(w http.ResponseWriter, r *http.Request, a *adminReq) {
	if r.URL.Query().Has("new") {
		s.adminNewClient(w, r, a)
		return
	}
	clients, err := s.store.ListClients(r.Context(), a.realm.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.adminPage(w, r, a, http.StatusOK, "admin_clients", "Clients", "", views.AdminClients{Clients: clients})
}

func (s *Server) adminNewClient(w http.ResponseWriter, r *http.Request, a *adminReq) {
	s.adminPage(w, r, a, http.StatusOK, "admin_client", "New client", "",
		views.ClientForm{Client: &store.Client{Protocol: store.ProtocolOIDC}, New: true})
}

// formLines splits a textarea into its non-empty, trimmed lines.
func formLines(v string) []string {
	var out []string
	for _, l := range strings.Split(v, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// clientFromForm copies the editable fields of the form into c.
func clientFromForm(r *http.Request, c *store.Client) {
	c.Name = strings.TrimSpace(r.PostFormValue("name"))
	c.RedirectURIs = formLines(r.PostFormValue("redirect_uris"))
	if c.Protocol == store.ProtocolOIDC {
		c.PostLogoutRedirectURIs = formLines(r.PostFormValue("post_logout_redirect_uris"))
	}
	if c.Protocol == store.ProtocolSAML {
		c.SAMLMetadata = strings.TrimSpace(r.PostFormValue("saml_metadata"))
		c.SAMLNameID = r.PostFormValue("saml_nameid")
		c.SAMLAttributes = []string{}
		for _, attr := range store.AllSAMLAttributes {
			if r.PostFormValue("saml_attributes_"+attr) == "1" {
				c.SAMLAttributes = append(c.SAMLAttributes, attr)
			}
		}
	}
}

const nameRequired = "The display name is required."

// generatedClientID makes an OIDC client ID from the display name, or a
// random one when the name has no letters or digits.
func generatedClientID(name string) string {
	if id := slug(name); id != "" {
		return id
	}
	return "client-" + strings.ToLower(store.RandomToken(6))
}

func (s *Server) adminCreateClient(w http.ResponseWriter, r *http.Request, a *adminReq) {
	c := &store.Client{RealmID: a.realm.ID, ClientID: strings.TrimSpace(r.PostFormValue("client_id")),
		Protocol: r.PostFormValue("protocol")}
	public := r.PostFormValue("public") == "1"
	clientFromForm(r, c)
	fail := func(msg string) {
		s.adminPage(w, r, a, http.StatusBadRequest, "admin_client", "New client", msg,
			views.ClientForm{Client: c, New: true, Public: public})
	}
	if c.Name == "" {
		fail(nameRequired)
		return
	}
	if c.ClientID == "" && c.Protocol == store.ProtocolOIDC {
		// The page's script fills the ID in from the display name; this
		// covers it being cleared.
		c.ClientID = generatedClientID(c.Name)
	}
	if c.Protocol == store.ProtocolSAML {
		if c.ClientID == "" {
			fail("The entity ID is required: the service provider's entity ID, usually its metadata URL.")
			return
		}
		if public {
			fail("Public applies to OpenID Connect clients only.")
			return
		}
		if err := ValidateSPMetadata(c.SAMLMetadata, c.ClientID); err != nil {
			fail(capitalize(err.Error()))
			return
		}
	}
	secret, err := s.store.CreateClient(r.Context(), c, !public)
	if errors.Is(err, store.ErrConflict) {
		fail("A client with this ID already exists.")
		return
	} else if err != nil {
		fail(capitalize(err.Error()))
		return
	}
	s.audit(a, "client created", "client_id", c.ClientID, "protocol", c.Protocol, "public", c.Public())
	if secret == "" {
		done(w, r, views.ClientPath(a.realm, c), "client-saved")
		return
	}
	// Shown once, in this response only.
	s.adminPage(w, r, a, http.StatusCreated, "admin_client", c.ClientID, "", views.ClientForm{Client: c, Secret: secret})
}

func (s *Server) adminFindClient(w http.ResponseWriter, r *http.Request, a *adminReq) *store.Client {
	c, err := s.store.ClientByClientID(r.Context(), a.realm.ID, r.PathValue("client"))
	if errors.Is(err, store.ErrNotFound) {
		note(r, "target", r.PathValue("client"))
		s.errorPage(w, r, http.StatusNotFound, a.realm, "No such client.")
		return nil
	} else if err != nil {
		s.serverError(w, r, err)
		return nil
	}
	return c
}

func (s *Server) adminClient(w http.ResponseWriter, r *http.Request, a *adminReq) {
	if c := s.adminFindClient(w, r, a); c != nil {
		s.adminPage(w, r, a, http.StatusOK, "admin_client", c.ClientID, "", views.ClientForm{Client: c})
	}
}

func (s *Server) adminUpdateClient(w http.ResponseWriter, r *http.Request, a *adminReq) {
	c := s.adminFindClient(w, r, a)
	if c == nil {
		return
	}
	clientFromForm(r, c)
	fail := func(msg string) {
		s.adminPage(w, r, a, http.StatusBadRequest, "admin_client", c.ClientID, msg, views.ClientForm{Client: c})
	}
	if c.Name == "" {
		fail(nameRequired)
		return
	}
	if c.Protocol == store.ProtocolSAML {
		if err := ValidateSPMetadata(c.SAMLMetadata, c.ClientID); err != nil {
			fail(capitalize(err.Error()))
			return
		}
	}
	if err := s.store.UpdateClient(r.Context(), c); err != nil {
		fail(capitalize(err.Error()))
		return
	}
	s.audit(a, "client updated", "client_id", c.ClientID)
	done(w, r, views.ClientPath(a.realm, c), "client-saved")
}

func (s *Server) adminRotateSecret(w http.ResponseWriter, r *http.Request, a *adminReq) {
	c := s.adminFindClient(w, r, a)
	if c == nil {
		return
	}
	secret, err := s.store.RotateClientSecret(r.Context(), c)
	if err != nil {
		s.adminPage(w, r, a, http.StatusBadRequest, "admin_client", c.ClientID, capitalize(err.Error()), views.ClientForm{Client: c})
		return
	}
	s.audit(a, "client secret rotated", "client_id", c.ClientID)
	s.adminPage(w, r, a, http.StatusOK, "admin_client", c.ClientID, "", views.ClientForm{Client: c, Secret: secret})
}

func (s *Server) adminDeleteClient(w http.ResponseWriter, r *http.Request, a *adminReq) {
	c := s.adminFindClient(w, r, a)
	if c == nil {
		return
	}
	if err := s.store.DeleteClient(r.Context(), a.realm.ID, c.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(a, "client deleted", "client_id", c.ClientID)
	done(w, r, views.AdminURL(a.realm, "/clients"), "client-deleted")
}

// ---- settings ----

func (s *Server) adminSettings(w http.ResponseWriter, r *http.Request, a *adminReq) {
	s.adminPage(w, r, a, http.StatusOK, "admin_settings", "Settings", "", views.SettingsFromRealm(a.realm))
}

func (s *Server) adminUpdateSettings(w http.ResponseWriter, r *http.Request, a *adminReq) {
	f := views.SettingsForm{
		DisplayName: strings.TrimSpace(r.PostFormValue("display_name")),
		LoginWith:   r.PostFormValue("login_with"),
		LogoURL:     strings.TrimSpace(r.PostFormValue("logo_url")),
		// Browsers send textarea line breaks as CRLF.
		CustomCSS: strings.ReplaceAll(r.PostFormValue("custom_css"), "\r\n", "\n"),
	}
	fail := func(msg string) { s.adminPage(w, r, a, http.StatusBadRequest, "admin_settings", "Settings", msg, f) }
	maxSecs := int64(store.MaxLifetime / time.Second)
	for _, t := range []struct {
		name string
		dst  *int64
	}{{"access_token_ttl", &f.AccessTTL}, {"refresh_token_ttl", &f.RefreshTTL}, {"session_ttl", &f.SessionTTL}} {
		n, err := strconv.ParseInt(strings.TrimSpace(r.PostFormValue(t.name)), 10, 64)
		if err != nil || n < 0 || n > maxSecs {
			fail(fmt.Sprintf("Lifetimes must be whole numbers of seconds, between 60 and %d.", maxSecs))
			return
		}
		*t.dst = n
	}
	if f.LoginWith == store.LoginEmail && (a.user.Email == "" || !a.user.EmailVerified) {
		fail("You have no verified email address, so switching to email-only sign-in would lock you out. Add one to your user first.")
		return
	}
	realm := *a.realm
	realm.DisplayName, realm.LoginWith, realm.LogoURL, realm.CustomCSS = f.DisplayName, f.LoginWith, f.LogoURL, f.CustomCSS
	realm.AccessTokenTTL = time.Duration(f.AccessTTL) * time.Second
	realm.RefreshTokenTTL = time.Duration(f.RefreshTTL) * time.Second
	realm.SessionTTL = time.Duration(f.SessionTTL) * time.Second
	if err := s.store.UpdateRealm(r.Context(), &realm); err != nil {
		fail(capitalize(err.Error()))
		return
	}
	s.audit(a, "settings updated")
	done(w, r, views.AdminURL(a.realm, "/settings"), "settings-saved")
}

func (s *Server) adminRotateKey(w http.ResponseWriter, r *http.Request, a *adminReq) {
	if err := s.store.RotateSigningKey(r.Context(), a.realm); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(a, "signing key rotated")
	done(w, r, views.AdminURL(a.realm, "/settings"), "key-rotated")
}

// slug makes a client ID from a name: lowercase ASCII letters and digits,
// with dashes between runs of them, at most 64 characters. The admin page's
// script does the same as the name is typed.
func slug(name string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			b.WriteRune(r)
			dash = false
		} else {
			dash = true
		}
	}
	s := b.String()
	if len(s) > 64 {
		s = strings.TrimRight(s[:64], "-")
	}
	return s
}

// capitalize turns a store error ("email address is not valid") into a
// sentence for the page.
func capitalize(msg string) string {
	if msg == "" {
		return msg
	}
	msg = strings.ToUpper(msg[:1]) + msg[1:]
	if !strings.HasSuffix(msg, ".") {
		msg += "."
	}
	return msg
}
