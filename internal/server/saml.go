package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/crewjam/saml"

	"github.com/selgesel/miniid/internal/store"
)

// samlIDP builds the crewjam IdentityProvider for a realm.
func (s *Server) samlIDP(r *http.Request, realm *store.Realm) (*saml.IdentityProvider, error) {
	keys, err := s.store.SigningKeys(r.Context(), realm.ID)
	if err != nil {
		return nil, err
	}
	var active *store.SigningKey
	var extra []*x509.Certificate
	for _, k := range keys {
		if k.Active && active == nil {
			active = k
		} else {
			extra = append(extra, k.Certificate)
		}
	}
	if active == nil {
		return nil, errors.New("realm has no active signing key")
	}
	base := s.issuer(realm) + "/protocol/saml"
	meta, _ := url.Parse(base + "/descriptor")
	sso, _ := url.Parse(base)
	return &saml.IdentityProvider{
		Key:                     active.Private,
		Signer:                  active.Private,
		Certificate:             active.Certificate,
		ExtraCertificates:       extra,
		MetadataURL:             *meta,
		SSOURL:                  *sso,
		ServiceProviderProvider: &samlSPProvider{s: s, realm: realm},
		SessionProvider:         &samlSessionProvider{s: s, realm: realm},
		NameIDFormats:           []saml.NameIDFormat{saml.EmailAddressNameIDFormat, saml.PersistentNameIDFormat, saml.UnspecifiedNameIDFormat},
		AssertionMaker:          shortAssertions{},
		RejectSHA1Signatures:    true,
		ReplayCache:             replayCache{s.samlReplay},
		OnError: func(w http.ResponseWriter, r *http.Request, status int, err error) {
			note(r, "err", err)
			s.errorPage(w, r, status, realm, "The SAML request could not be processed.")
		},
	}, nil
}

func (s *Server) samlMetadata(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	idp, err := s.samlIDP(r, realm)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	idp.ServeMetadata(w, r)
}

func (s *Server) samlSSO(w http.ResponseWriter, r *http.Request, realm *store.Realm) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h := r.URL.Query().Get(samlResumeParam); h != "" && r.Method == http.MethodGet {
		// Back from the login page for a request that arrived by POST:
		// replay the original form, signature and all.
		p, ok := s.samlPending.get(realm.Name + "|" + h)
		if !ok {
			s.errorPage(w, r, http.StatusBadRequest, realm, "This sign-in request has expired. Go back to the application and try again.")
			return
		}
		r2 := r.Clone(r.Context())
		body := p.Encode()
		r2.Method = http.MethodPost
		r2.URL.RawQuery = ""
		r2.Body = io.NopCloser(strings.NewReader(body))
		r2.ContentLength = int64(len(body))
		r2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r2.Form, r2.PostForm = nil, nil
		r = r2
	} else if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, samlMaxPost)
	}
	idp, err := s.samlIDP(r, realm)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	// The auto-POST page crewjam writes runs two fixed inline scripts; allow
	// exactly those (our own pages replace this header when they render).
	w.Header().Set("Content-Security-Policy", samlPostCSP)
	idp.ServeSSO(w, r)
}

// samlPostScripts are the inline scripts of crewjam's response forms.
var samlPostScripts = []string{
	"document.getElementById('SAMLSubmitButton').style.visibility='hidden';",
	"document.getElementById('SAMLResponseForm').submit();",
}

var samlPostCSP = func() string {
	csp := "default-src 'none'; script-src"
	for _, sc := range samlPostScripts {
		h := sha256.Sum256([]byte(sc))
		csp += " 'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
	}
	return csp + "; base-uri 'none'; frame-ancestors 'none'"
}()

const (
	// samlResumeParam names a stashed POST AuthnRequest in the URL the login
	// page returns to.
	samlResumeParam = "_miniid_resume"
	samlMaxPost     = 64 << 10
	// samlPendingTTL is how long a user may take at the login form.
	samlPendingTTL = 15 * time.Minute
	// samlAssertionTTL bounds how long an issued assertion is valid. The
	// request may be up to saml.MaxIssueDelay old (time at the login form);
	// the assertion itself only needs to survive the browser POST.
	samlAssertionTTL = 2 * time.Minute
)

// shortAssertions makes crewjam's default assertion, then caps its validity
// at samlAssertionTTL: crewjam derives it from MaxIssueDelay, which we raise
// to give people time at the login form.
type shortAssertions struct{}

func (shortAssertions) MakeAssertion(req *saml.IdpAuthnRequest, session *saml.Session) error {
	if err := (saml.DefaultAssertionMaker{}).MakeAssertion(req, session); err != nil {
		return err
	}
	a := req.Assertion
	if a == nil {
		return nil
	}
	limit := req.Now.Add(samlAssertionTTL)
	if a.Conditions != nil && a.Conditions.NotOnOrAfter.After(limit) {
		a.Conditions.NotOnOrAfter = limit
	}
	if a.Subject != nil {
		for i := range a.Subject.SubjectConfirmations {
			if d := a.Subject.SubjectConfirmations[i].SubjectConfirmationData; d != nil && d.NotOnOrAfter.After(limit) {
				d.NotOnOrAfter = limit
			}
		}
	}
	return nil
}

type samlSPProvider struct {
	s     *Server
	realm *store.Realm
}

func (p *samlSPProvider) GetServiceProvider(r *http.Request, entityID string) (*saml.EntityDescriptor, error) {
	c, err := p.s.store.ClientByClientID(r.Context(), p.realm.ID, entityID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && c.Protocol != store.ProtocolSAML) {
		return nil, os.ErrNotExist
	} else if err != nil {
		return nil, err
	}
	return p.s.spDescriptor(c)
}

// spDescriptor returns the SP's metadata: the uploaded XML if there is any,
// otherwise a minimal descriptor built from the configured ACS URLs. Parsed
// metadata is cached by content.
func (s *Server) spDescriptor(c *store.Client) (*saml.EntityDescriptor, error) {
	if strings.TrimSpace(c.SAMLMetadata) != "" {
		sum := sha256.Sum256([]byte(c.SAMLMetadata))
		key := c.ClientID + "|" + hex.EncodeToString(sum[:])
		if ed, ok := s.spMetadata.get(key); ok {
			return ed, nil
		}
		ed, err := parseSPMetadata(c)
		if err != nil {
			return nil, err
		}
		s.spMetadata.add(key, ed, time.Now().Add(time.Hour))
		return ed, nil
	}
	return spDescriptorFromACS(c), nil
}

func parseSPMetadata(c *store.Client) (*saml.EntityDescriptor, error) {
	var ed saml.EntityDescriptor
	if err := xml.Unmarshal([]byte(c.SAMLMetadata), &ed); err != nil {
		return nil, fmt.Errorf("client %s: invalid SP metadata: %w", c.ClientID, err)
	}
	if ed.EntityID != c.ClientID {
		return nil, fmt.Errorf("client %s: SP metadata is for entity %q", c.ClientID, ed.EntityID)
	}
	return &ed, nil
}

func spDescriptorFromACS(c *store.Client) *saml.EntityDescriptor {
	sp := saml.SPSSODescriptor{
		SSODescriptor: saml.SSODescriptor{
			RoleDescriptor: saml.RoleDescriptor{ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol"},
		},
	}
	for i, acs := range c.RedirectURIs {
		sp.AssertionConsumerServices = append(sp.AssertionConsumerServices, saml.IndexedEndpoint{
			Binding: saml.HTTPPostBinding, Location: acs, Index: i + 1,
		})
	}
	return &saml.EntityDescriptor{EntityID: c.ClientID, SPSSODescriptors: []saml.SPSSODescriptor{sp}}
}

// ValidateSPMetadata reports whether metadata XML can be used for the SAML
// client whose entity ID is clientID. The metadata must describe that very
// entity: otherwise a client could obtain assertions addressed to another SP.
func ValidateSPMetadata(raw, clientID string) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	if len(raw) > store.MaxSAMLMetadata {
		return fmt.Errorf("SP metadata is larger than %d KB", store.MaxSAMLMetadata>>10)
	}
	var ed saml.EntityDescriptor
	if err := xml.Unmarshal([]byte(raw), &ed); err != nil {
		return fmt.Errorf("invalid SP metadata: %w", err)
	}
	if ed.EntityID != clientID {
		return fmt.Errorf("SP metadata is for entity %q, not %q", ed.EntityID, clientID)
	}
	if len(ed.SPSSODescriptors) == 0 {
		return errors.New("SP metadata has no SPSSODescriptor")
	}
	return nil
}

type samlSessionProvider struct {
	s     *Server
	realm *store.Realm
}

func (p *samlSessionProvider) GetSession(w http.ResponseWriter, r *http.Request, req *saml.IdpAuthnRequest) *saml.Session {
	s, realm := p.s, p.realm
	sess, user := s.currentSession(r, realm)
	if req.Request.ForceAuthn != nil && *req.Request.ForceAuthn {
		// The SP asked for a fresh login. We remember which session (if any)
		// the user had when we first saw this request; only a newer session,
		// created by the login we then asked for, satisfies it. (Comparing
		// with the SP's IssueInstant would loop when the SP clock runs ahead.)
		issuer := ""
		if req.Request.Issuer != nil {
			issuer = req.Request.Issuer.Value
		}
		key := realm.Name + "|" + issuer + "|" + req.Request.ID
		tag := s.sessionTag(sess)
		rec, ok := s.samlForce.get(key)
		if ok && sess != nil && rec.tag != tag && sess.AuthTime.Unix() >= rec.seen.Unix() {
			s.samlForce.delete(key)
		} else {
			if !ok {
				s.samlForce.add(key, forceRecord{tag: tag, seen: time.Now()}, time.Now().Add(samlPendingTTL))
			}
			sess = nil
		}
	}
	if sess == nil {
		if req.Request.IsPassive != nil && *req.Request.IsPassive {
			_ = req.IDP.SendErrorResponse(w, req, &saml.StatusError{
				TopLevel: saml.StatusResponder, SecondLevel: saml.StatusNoPassive,
			})
			return nil
		}
		returnTo, err := s.samlReturnURL(r, realm)
		if err != nil {
			note(r, "err", err)
			s.errorPage(w, r, http.StatusBadRequest, realm, "The SAML request could not be processed.")
			return nil
		}
		http.Redirect(w, r, loginURL(realm, returnTo), http.StatusFound)
		return nil
	}

	client, err := s.store.ClientByClientID(r.Context(), realm.ID, req.ServiceProviderMetadata.EntityID)
	if err != nil {
		note(r, "entity_id", req.ServiceProviderMetadata.EntityID)
		s.errorPage(w, r, http.StatusBadRequest, realm, "Unknown service provider.")
		return nil
	}
	// Only a verified address is asserted: SAML has no email_verified flag,
	// so SPs take whatever we send as proven.
	email := ""
	if user.EmailVerified {
		email = user.Email
	}
	nameID, format := email, string(saml.EmailAddressNameIDFormat)
	switch client.SAMLNameID {
	case store.NameIDUsername:
		nameID, format = user.Username, string(saml.UnspecifiedNameIDFormat)
	case store.NameIDPersistent:
		nameID, format = pairwiseID(realm, user.Sub, client.ClientID), string(saml.PersistentNameIDFormat)
	default:
		if email == "" {
			s.errorPage(w, r, http.StatusForbidden, realm, "This application needs a verified email address, and your account has none. Ask your administrator to add one.")
			return nil
		}
	}
	attr := func(name string, values ...string) saml.Attribute {
		a := saml.Attribute{Name: name, NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"}
		for _, v := range values {
			a.Values = append(a.Values, saml.AttributeValue{Type: "xs:string", Value: v})
		}
		return a
	}
	// Release only the attribute groups configured for this SP.
	out := &saml.Session{
		ID:           store.RandomToken(16),
		CreateTime:   sess.AuthTime,
		ExpireTime:   sess.ExpiresAt,
		Index:        s.mac("saml-session-index", sess.IDHash)[:32],
		NameID:       nameID,
		NameIDFormat: format,
	}
	if client.Releases(store.SAMLAttrUsername) {
		out.UserName = user.Username
		out.CustomAttributes = append(out.CustomAttributes, attr("username", user.Username))
	}
	if client.Releases(store.SAMLAttrEmail) && email != "" {
		out.UserEmail = email
		out.CustomAttributes = append(out.CustomAttributes, attr("email", email))
	}
	if client.Releases(store.SAMLAttrName) {
		out.UserCommonName, out.UserGivenName, out.UserSurname = user.FullName(), user.FirstName, user.LastName
	}
	if client.Releases(store.SAMLAttrGroups) && len(user.Groups) > 0 {
		out.Groups = user.Groups
		out.CustomAttributes = append(out.CustomAttributes, attr("groups", user.Groups...))
	}
	return out
}

// samlReturnURL is where the login page sends the user back to. A
// redirect-binding request is replayed as-is (its signature lives in the
// query string). A POST-binding request (including SimpleSign, whose
// signature covers the posted fields) is stashed server-side and replayed
// verbatim from a short random handle.
func (s *Server) samlReturnURL(r *http.Request, realm *store.Realm) (string, error) {
	if r.Method == http.MethodGet {
		return r.URL.RequestURI(), nil
	}
	if err := r.ParseForm(); err != nil {
		return "", err
	}
	form := url.Values{}
	for _, k := range []string{"SAMLRequest", "RelayState", "SigAlg", "Signature"} {
		if v, ok := r.PostForm[k]; ok {
			form[k] = v
		}
	}
	h := store.RandomToken(16)
	s.samlPending.add(realm.Name+"|"+h, form, time.Now().Add(samlPendingTTL))
	return r.URL.Path + "?" + url.Values{samlResumeParam: {h}}.Encode(), nil
}

type forceRecord struct {
	tag  string
	seen time.Time
}

// sessionTag is an opaque name for a session (or "none"), safe to keep in memory.
func (s *Server) sessionTag(sess *store.Session) string {
	if sess == nil {
		return "none"
	}
	return s.mac("sid", sess.IDHash)[:16]
}

// pairwiseID is the persistent NameID of a user for one SP: stable, but
// different for every SP so they cannot correlate users.
func pairwiseID(realm *store.Realm, sub, entityID string) string {
	h := hmac.New(sha256.New, []byte(realm.PairwiseSecret))
	fmt.Fprintf(h, "%d:%s;%d:%s;", len(sub), sub, len(entityID), entityID)
	return hex.EncodeToString(h.Sum(nil))
}
