package server

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/selgesel/miniid/internal/password"
	"github.com/selgesel/miniid/internal/store"
	"github.com/selgesel/miniid/internal/ui/views"
)

const csrfCookieBase = "miniid_csrf"

// cookieName prefixes cookie names with __Host- under https: browsers then
// only accept the cookie from this exact host, over https, with Path=/ and
// no Domain, so a sibling subdomain cannot plant or overwrite it.
func (s *Server) cookieName(base string) string {
	if s.secureCookies() {
		return "__Host-" + base
	}
	return base
}

func (s *Server) sessionCookieName(realm *store.Realm) string {
	return s.cookieName("miniid_session_" + realm.Name)
}

func (s *Server) csrfCookie() string { return s.cookieName(csrfCookieBase) }

// currentSession returns the signed-in session and user for a realm, or nil.
func (s *Server) currentSession(r *http.Request, realm *store.Realm) (*store.Session, *store.User) {
	c, err := r.Cookie(s.sessionCookieName(realm))
	if err != nil || c.Value == "" {
		return nil, nil
	}
	sess, err := s.store.SessionByToken(r.Context(), realm.ID, c.Value)
	if err != nil {
		return nil, nil
	}
	user, err := s.store.UserByID(r.Context(), realm.ID, sess.UserID)
	if err != nil || user.Disabled {
		return nil, nil
	}
	return sess, user
}

func (s *Server) setSessionCookie(w http.ResponseWriter, realm *store.Realm, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.sessionCookieName(realm),
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   s.secureCookies(),
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, realm *store.Realm) {
	s.setSessionCookie(w, realm, "", -1)
}

// loginCSRF returns the double-submit token for the pre-login forms,
// setting the cookie if needed.
func (s *Server) loginCSRF(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(s.csrfCookie()); err == nil && len(c.Value) >= 32 {
		return c.Value
	}
	tok := store.RandomToken(24)
	http.SetCookie(w, &http.Cookie{
		Name: s.csrfCookie(), Value: tok, Path: "/", HttpOnly: true,
		Secure: s.secureCookies(), SameSite: http.SameSiteLaxMode,
	})
	return tok
}

func (s *Server) checkLoginCSRF(r *http.Request) bool {
	c, err := r.Cookie(s.csrfCookie())
	// The server only issues 32-character tokens; anything shorter was
	// planted (for example by a sibling subdomain) and is not trusted.
	if err != nil || len(c.Value) < 32 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(r.PostFormValue("csrf"))) == 1
}

// loginURL builds the URL of the realm's login page that returns to returnTo.
func loginURL(realm *store.Realm, returnTo string) string {
	return "/realms/" + realm.Name + "/login?return_to=" + url.QueryEscape(returnTo)
}

type loginForm = views.LoginForm

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	returnTo, ok := safeReturnTo(r.URL.Query().Get("return_to"))
	if !ok {
		returnTo = "/realms/" + realm.Name + "/account"
	}
	s.render(w, r, http.StatusOK, "login", pageData{
		Title: "Sign in", Realm: realm, CSRF: s.loginCSRF(w, r),
		Data: loginForm{ReturnTo: returnTo, Username: r.URL.Query().Get("login_hint")},
	})
}

func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	if err := r.ParseForm(); err != nil {
		s.errorPage(w, r, http.StatusBadRequest, realm, "Malformed request.")
		return
	}
	returnTo, ok := safeReturnTo(r.PostFormValue("return_to"))
	if !ok {
		returnTo = "/realms/" + realm.Name + "/account"
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	form := loginForm{ReturnTo: returnTo, Username: username}
	fail := func(status int, msg string) {
		s.render(w, r, status, "login", pageData{Title: "Sign in", Realm: realm, CSRF: s.loginCSRF(w, r), Error: msg, Data: form})
	}
	if !s.checkLoginCSRF(r) {
		fail(http.StatusForbidden, "Your sign-in form expired. Please try again.")
		return
	}

	pw := r.PostFormValue("password")
	user, err := s.store.UserForLogin(r.Context(), realm, username)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, r, err)
		return
	}

	// Count attempts per address, per typed identifier and, once resolved,
	// per account, so switching between username and email does not double
	// the attempts. The attempt is counted before the password is checked, so
	// parallel requests cannot all pass a nearly exhausted limit.
	ipKey := "ip:" + rateLimitIP(s.clientIP(r))
	keys := []limitKey{{ipKey, maxFailsPerIP}, {"login:" + realm.Name + ":" + strings.ToLower(username), maxFailsPerUser}}
	if user != nil {
		keys = append(keys, limitKey{"account:" + strconv.FormatInt(user.ID, 10), maxFailsPerUser})
	}
	invalid := "Invalid " + strings.ToLower(realm.LoginLabel()) + " or password."
	switch hit := s.limiter.reserve(keys...); {
	case hit == ipKey:
		fail(http.StatusTooManyRequests, "Too many failed attempts. Try again in a few minutes.")
		return
	case hit != "":
		// A locked identifier or account gets the same answer, after the same
		// work, as a wrong password, so the lockout does not reveal which
		// identifiers belong to which account.
		password.VerifyDummy(pw)
		s.log.Info("login blocked", "realm", realm.Name, "identifier", username, "ip", s.clientIP(r))
		fail(http.StatusUnauthorized, invalid)
		return
	}

	s.passwordChecks.Add(1)
	if user == nil {
		password.VerifyDummy(pw)
	}
	if user == nil || !user.CheckPassword(pw) || user.Disabled {
		s.log.Info("login failed", "realm", realm.Name, "identifier", username, "ip", s.clientIP(r))
		fail(http.StatusUnauthorized, invalid)
		return
	}
	for _, k := range keys[1:] {
		s.limiter.reset(k.key)
	}

	// Replace any existing session to avoid session fixation.
	if old, _ := s.currentSession(r, realm); old != nil {
		_ = s.store.EndSession(r.Context(), old.IDHash)
	}
	token, sess, err := s.store.CreateSession(r.Context(), realm, user.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.setSessionCookie(w, realm, token, int(sess.ExpiresAt.Sub(sess.AuthTime).Seconds()))
	s.log.Info("login", "realm", realm.Name, "username", user.Username, "ip", s.clientIP(r))
	http.Redirect(w, r, returnTo, http.StatusSeeOther)
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	sess, user := s.currentSession(r, realm)
	if sess == nil {
		http.Redirect(w, r, loginURL(realm, r.URL.RequestURI()), http.StatusFound)
		return
	}
	d := pageData{Title: "Your account", Realm: realm, CSRF: sess.CSRF, Data: user}
	if r.URL.Query().Get("changed") == "1" {
		d.Notice = "Your password was changed. Other sessions were signed out."
	}
	s.render(w, r, http.StatusOK, "account", d)
}

func (s *Server) accountPassword(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	sess, user := s.currentSession(r, realm)
	if sess == nil {
		http.Redirect(w, r, loginURL(realm, "/realms/"+realm.Name+"/account"), http.StatusSeeOther)
		return
	}
	render := func(status int, msg string) {
		s.render(w, r, status, "account", pageData{Title: "Your account", Realm: realm, CSRF: sess.CSRF, Error: msg, Data: user})
	}
	if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(sess.CSRF)) != 1 {
		render(http.StatusForbidden, "Your form expired. Please try again.")
		return
	}
	// The current-password check is a password oracle for anyone holding the
	// session, so it shares the account's login attempt budget.
	acctKey := "account:" + strconv.FormatInt(user.ID, 10)
	if s.limiter.reserve(limitKey{acctKey, maxFailsPerUser}) != "" {
		render(http.StatusTooManyRequests, "Too many failed attempts. Try again in a few minutes.")
		return
	}
	if !user.CheckPassword(r.PostFormValue("current")) {
		render(http.StatusUnauthorized, "Your current password is incorrect.")
		return
	}
	s.limiter.reset(acctKey)
	if r.PostFormValue("new") != r.PostFormValue("confirm") {
		render(http.StatusBadRequest, "The new passwords do not match.")
		return
	}
	if err := s.store.SetPassword(r.Context(), user, r.PostFormValue("new")); err != nil {
		render(http.StatusBadRequest, err.Error())
		return
	}
	// SetPassword ended every session, this one included; start a fresh one.
	token, ns, err := s.store.CreateSession(r.Context(), realm, user.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.setSessionCookie(w, realm, token, int(ns.ExpiresAt.Sub(ns.AuthTime).Seconds()))
	http.Redirect(w, r, "/realms/"+realm.Name+"/account?changed=1", http.StatusSeeOther)
}
