package server

// These tests come from a security review. Each "Fixed" comment describes
// an issue as it was found (in the present tense of the code at the time)
// and the test now guards the fix; "Held up" tests cover attacks that
// already failed during the review.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"html"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"

	"github.com/selgesel/miniid/internal/store"
)

const secRSASHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"

// secResponse is the part of a SAML Response the tests look at.
type secResponse struct {
	Destination  string `xml:",attr"`
	InResponseTo string `xml:",attr"`
	Status       struct {
		StatusCode struct {
			Value      string `xml:",attr"`
			StatusCode *struct {
				Value string `xml:",attr"`
			}
		}
	}
	EncryptedAssertion *struct{}
	Assertion          *struct {
		IssueInstant time.Time `xml:",attr"`
		Signature    *struct {
			SignedInfo struct {
				SignatureMethod struct {
					Algorithm string `xml:",attr"`
				}
			}
		}
		Subject struct {
			NameID struct {
				Format string `xml:",attr"`
				Value  string `xml:",chardata"`
			}
			SubjectConfirmation struct {
				SubjectConfirmationData struct {
					NotOnOrAfter time.Time `xml:",attr"`
					Recipient    string    `xml:",attr"`
				}
			}
		}
		Conditions struct {
			NotBefore           time.Time `xml:",attr"`
			NotOnOrAfter        time.Time `xml:",attr"`
			AudienceRestriction struct {
				Audience string
			}
		}
		AuthnStatement struct {
			AuthnInstant time.Time `xml:",attr"`
		}
		Attributes []struct {
			Name   string   `xml:",attr"`
			Values []string `xml:"AttributeValue"`
		} `xml:"AttributeStatement>Attribute"`
	}
}

func (r *secResponse) attr(name string) []string {
	if r.Assertion == nil {
		return nil
	}
	for _, a := range r.Assertion.Attributes {
		if a.Name == name {
			return a.Values
		}
	}
	return nil
}

func secAddSAMLClient(t *testing.T, e *env, realm *store.Realm, entity, acs, nameID, metadata string) {
	t.Helper()
	c := &store.Client{RealmID: realm.ID, ClientID: entity, Protocol: store.ProtocolSAML, SAMLNameID: nameID, SAMLMetadata: metadata}
	if acs != "" {
		c.RedirectURIs = []string{acs}
	}
	if _, err := e.st.CreateClient(context.Background(), c, false); err != nil {
		t.Fatal(err)
	}
}

func secIdPMeta(t *testing.T, e *env, realm string) *saml.EntityDescriptor {
	t.Helper()
	resp, err := http.Get(e.ts.URL + "/realms/" + realm + "/protocol/saml/descriptor")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("metadata: %v", err)
	}
	var md saml.EntityDescriptor
	if err := xml.Unmarshal([]byte(body(t, resp)), &md); err != nil {
		t.Fatal(err)
	}
	return &md
}

func secSP(t *testing.T, e *env, realm, entity, acs string) *saml.ServiceProvider {
	t.Helper()
	acsURL, _ := url.Parse(acs)
	metaURL, _ := url.Parse(entity)
	return &saml.ServiceProvider{EntityID: entity, AcsURL: *acsURL, MetadataURL: *metaURL, IDPMetadata: secIdPMeta(t, e, realm)}
}

// secSigningSP returns an SP that signs its requests, with metadata that says so.
func secSigningSP(t *testing.T, e *env, realm, entity, acs string) (*saml.ServiceProvider, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	sp := secSP(t, e, realm, entity, acs)
	sp.Key, sp.Certificate, sp.SignatureMethod = key, cert, secRSASHA256
	return sp, key
}

func secMetadataXML(t *testing.T, sp *saml.ServiceProvider) string {
	t.Helper()
	b, err := xml.Marshal(sp.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// secRedirect builds an HTTP-Redirect binding URL for a request that mutate
// may change (before signing, if the SP signs).
func secRedirect(t *testing.T, sp *saml.ServiceProvider, relay string, mutate func(*saml.AuthnRequest)) (string, *saml.AuthnRequest) {
	t.Helper()
	req, err := sp.MakeAuthenticationRequest(sp.GetSSOBindingLocation(saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(req)
	}
	u, err := req.Redirect(relay, sp)
	if err != nil {
		t.Fatal(err)
	}
	return u.String(), req
}

func secLoggedIn(t *testing.T, e *env) *http.Client {
	t.Helper()
	c := e.browser()
	resp, err := c.Get(e.ts.URL + "/realms/lab/login")
	if err != nil {
		t.Fatal(err)
	}
	resp = e.login(c, resp, "lab", "alice", alicePW)
	resp.Body.Close()
	return c
}

// secParse returns the SAML Response in page, or nil if there is none.
func secParse(t *testing.T, page string) *secResponse {
	t.Helper()
	m := samlFormRe.FindStringSubmatch(page)
	if m == nil {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(html.UnescapeString(m[1]))
	if err != nil {
		t.Fatal(err)
	}
	var r secResponse
	if err := xml.Unmarshal(raw, &r); err != nil {
		t.Fatalf("parse response: %v\n%s", err, raw)
	}
	return &r
}

func secGet(t *testing.T, c *http.Client, u string) (*http.Response, string) {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	return resp, body(t, resp)
}

const (
	secWiki    = "https://wiki.test/saml/metadata"
	secWikiACS = "https://wiki.test/saml/acs"
)

// ---------------------------------------------------------------------------
// Fixed: the global saml.MaxIssueDelay = 15m (server.go init) also sets the
// lifetime of every bearer assertion the IdP issues to 15 minutes, instead of
// crewjam's 90 seconds. A leaked assertion (proxy/browser logs, a malicious
// browser extension, an SP that does not cache assertion IDs) stays usable
// ten times longer.
func TestSAMLSecurity_AssertionLifetimeExtendedByMaxIssueDelay(t *testing.T) {
	e := setup(t)
	secAddSAMLClient(t, e, e.realm, secWiki, secWikiACS, store.NameIDEmail, "")
	sp := secSP(t, e, "lab", secWiki, secWikiACS)
	c := secLoggedIn(t, e)
	u, _ := secRedirect(t, sp, "", nil)
	_, page := secGet(t, c, u)
	r := secParse(t, page)
	if r == nil || r.Assertion == nil {
		t.Fatalf("no assertion: %s", page)
	}
	a := r.Assertion
	const limit = 5 * time.Minute
	if d := a.Conditions.NotOnOrAfter.Sub(a.IssueInstant); d > limit {
		t.Errorf("assertion Conditions valid for %s after issue (want <= %s)", d, limit)
	}
	if d := a.Subject.SubjectConfirmation.SubjectConfirmationData.NotOnOrAfter.Sub(a.IssueInstant); d > limit {
		t.Errorf("bearer SubjectConfirmation valid for %s after issue (want <= %s)", d, limit)
	}
}

// ---------------------------------------------------------------------------
// Fixed: uploaded SP metadata is not checked against the client's entity ID.
// Whoever supplies the metadata for client "https://evil.test" can claim the
// entity ID of another SP ("https://payroll.test"). The IdP then issues
// assertions whose Audience is payroll's, delivers them to evil's ACS, and
// picks the NameID policy of the payroll client.
func TestSAMLSecurity_MetadataEntityIDNotBoundToClient(t *testing.T) {
	e := setup(t)
	const payroll, payrollACS = "https://payroll.test/sp", "https://payroll.test/acs"
	const evil, evilACS = "https://evil.test/sp", "https://evil.test/acs"
	secAddSAMLClient(t, e, e.realm, payroll, payrollACS, store.NameIDEmail, "")

	// The metadata the evil SP hands to the administrator.
	fake := secSP(t, e, "lab", payroll, evilACS)
	md := secMetadataXML(t, fake)

	st, obj, _ := e.mgmtDo("POST", "/api/realms/lab/clients", testAPIKey, map[string]any{"name": "SP",
		"client_id": evil, "protocol": "saml", "saml_metadata": md, "public": true})
	if st/100 == 2 {
		t.Errorf("client %q was created with metadata for entity %q (status %d %v)", evil, payroll, st, obj)
	} else {
		return // refused: fixed
	}

	evilSP := secSP(t, e, "lab", evil, evilACS)
	c := secLoggedIn(t, e)
	u, _ := secRedirect(t, evilSP, "", nil)
	_, page := secGet(t, c, u)
	if r := secParse(t, page); r != nil && r.Assertion != nil {
		aud := r.Assertion.Conditions.AudienceRestriction.Audience
		if aud != evil {
			t.Errorf("request issued by %s got an assertion for audience %q delivered to %q", evil, aud, r.Destination)
		}
	}
}

// ---------------------------------------------------------------------------
// Fixed: the emailAddress NameID (the default for SAML clients) and the email
// attributes carry the user's address whether or not it is verified. miniid
// itself refuses unverified addresses as login identifiers, and OIDC tells
// relying parties email_verified=false, but SAML has no such signal: an SP
// that keys accounts on the NameID links whoever has the unverified address
// to the real owner's account.
func TestSAMLSecurity_UnverifiedEmailUsedAsNameID(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	mallory := &store.User{RealmID: e.realm.ID, Username: "mallory", Email: "ceo@example.com", EmailVerified: false}
	if err := e.st.CreateUser(ctx, mallory, "mallory-password"); err != nil {
		t.Fatal(err)
	}
	secAddSAMLClient(t, e, e.realm, secWiki, secWikiACS, store.NameIDEmail, "")
	sp := secSP(t, e, "lab", secWiki, secWikiACS)
	c := e.browser()
	u, _ := secRedirect(t, sp, "", nil)
	resp, _ := c.Get(u)
	resp = e.login(c, resp, "lab", "mallory", "mallory-password")
	page := body(t, resp)
	r := secParse(t, page)
	if r == nil || r.Assertion == nil {
		return // refused: fixed
	}
	if got := r.Assertion.Subject.NameID.Value; got == "ceo@example.com" {
		t.Errorf("assertion NameID is the unverified address %q", got)
	}
}

// ---------------------------------------------------------------------------
// Fixed (privacy): the "persistent" NameID is the user's global sub, the same
// for every SP and equal to the OIDC sub, and every assertion (whatever the
// NameID policy) carries it again as the subject-id attribute. Colluding SPs
// can correlate users; an SP configured for a pseudonymous persistent NameID
// still learns a global identifier. saml-core §8.3.7 asks for a pair-wise
// pseudonym per SP.
func TestSAMLSecurity_PersistentNameIDNotPairwise(t *testing.T) {
	e := setup(t)
	const a, aACS = "https://a.test/sp", "https://a.test/acs"
	const b, bACS = "https://b.test/sp", "https://b.test/acs"
	secAddSAMLClient(t, e, e.realm, a, aACS, store.NameIDPersistent, "")
	secAddSAMLClient(t, e, e.realm, b, bACS, store.NameIDPersistent, "")
	c := secLoggedIn(t, e)
	var ids []string
	for _, sp := range []*saml.ServiceProvider{secSP(t, e, "lab", a, aACS), secSP(t, e, "lab", b, bACS)} {
		u, _ := secRedirect(t, sp, "", nil)
		_, page := secGet(t, c, u)
		r := secParse(t, page)
		if r == nil || r.Assertion == nil {
			t.Fatalf("no assertion: %s", page)
		}
		ids = append(ids, r.Assertion.Subject.NameID.Value)
		if sid := r.attr("urn:oasis:names:tc:SAML:attribute:subject-id"); len(sid) > 0 && sid[0] == r.Assertion.Subject.NameID.Value && len(ids) == 1 {
			t.Logf("subject-id attribute repeats the persistent NameID %q", sid[0])
		}
	}
	if ids[0] == ids[1] {
		t.Errorf("persistent NameID is identical for two SPs: %q", ids[0])
	}
}

// ---------------------------------------------------------------------------
// Fixed bug (availability): ForceAuthn is decided by comparing the session's auth
// time with the request's IssueInstant. crewjam accepts IssueInstants up to
// MaxClockSkew (180s) in the future, so an SP whose clock runs a minute or two
// ahead sends the user from the login form back to the login form until its
// IssueInstant has passed.
func TestSAMLSecurity_ForceAuthnLoginLoopWithSPClockAhead(t *testing.T) {
	e := setup(t)
	secAddSAMLClient(t, e, e.realm, secWiki, secWikiACS, store.NameIDEmail, "")
	sp := secSP(t, e, "lab", secWiki, secWikiACS)
	c := e.browser()
	force := true
	u, _ := secRedirect(t, sp, "", func(r *saml.AuthnRequest) {
		r.ForceAuthn = &force
		r.IssueInstant = time.Now().Add(2 * time.Minute)
	})
	resp, _ := c.Get(u)
	resp = e.login(c, resp, "lab", "alice", alicePW)
	page := body(t, resp)
	if r := secParse(t, page); r == nil || r.Assertion == nil {
		t.Errorf("after a successful login the user is not sent to the SP (at %s): login loop", resp.Request.URL.Path)
	}
}

// ---------------------------------------------------------------------------
// Fixed bug (availability): a request sent with the HTTP-POST-SimpleSign binding is
// re-encoded for the login redirect without its signature (samlReturnURL), so
// for an SP whose metadata says AuthnRequestsSigned="true" the request is
// refused after the user logs in.
func TestSAMLSecurity_SimpleSignRequestSurvivesLogin(t *testing.T) {
	e := setup(t)
	sp, key := secSigningSP(t, e, "lab", secWiki, secWikiACS)
	secAddSAMLClient(t, e, e.realm, secWiki, "", store.NameIDEmail, secMetadataXML(t, sp))

	sso := e.ts.URL + "/realms/lab/protocol/saml"
	req, err := sp.MakeAuthenticationRequest(sso, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	doc.SetRoot(req.Element())
	raw, _ := doc.WriteToBytes()
	const relay = "rs-1"
	signed := []byte("SAMLRequest=" + string(raw) + "&RelayState=" + relay + "&SigAlg=" + secRSASHA256)
	h := sha256.Sum256(signed)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
	if err != nil {
		t.Fatal(err)
	}
	c := e.browser()
	resp, err := c.PostForm(sso, url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(raw)}, "RelayState": {relay},
		"SigAlg": {secRSASHA256}, "Signature": {base64.StdEncoding.EncodeToString(sig)}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resp.Request.URL.Path, "/login") {
		t.Fatalf("SimpleSign request not accepted before login (%d): %s", resp.StatusCode, body(t, resp))
	}
	resp = e.login(c, resp, "lab", "alice", alicePW)
	page := body(t, resp)
	if !samlFormRe.MatchString(page) {
		t.Errorf("signed SimpleSign request refused after login (%d)", resp.StatusCode)
	}
	// The very same signed request, sent again, is a replay and is refused.
	resp, _ = c.PostForm(sso, url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(raw)}, "RelayState": {relay},
		"SigAlg": {secRSASHA256}, "Signature": {base64.StdEncoding.EncodeToString(sig)}})
	if samlFormRe.MatchString(body(t, resp)) {
		t.Error("replayed SimpleSign request answered again")
	}
}

// ---------------------------------------------------------------------------
// Fixed (low, hardening-level): no ReplayCache is configured, so a captured
// signed AuthnRequest can be replayed for as long as MaxIssueDelay (15m)
// allows, getting a fresh assertion with the original InResponseTo each time.
// Combined with the timestamp-based ForceAuthn check, a signed ForceAuthn
// request that was answered once with a fresh login keeps producing
// assertions without re-authentication.
func TestSAMLSecurity_SignedAuthnRequestReplay(t *testing.T) {
	e := setup(t)
	sp, _ := secSigningSP(t, e, "lab", secWiki, secWikiACS)
	secAddSAMLClient(t, e, e.realm, secWiki, "", store.NameIDEmail, secMetadataXML(t, sp))
	c := secLoggedIn(t, e)
	u, _ := secRedirect(t, sp, "", nil)
	_, page := secGet(t, c, u)
	if !samlFormRe.MatchString(page) {
		t.Fatalf("signed request refused: %s", page)
	}
	_, page = secGet(t, c, u)
	if samlFormRe.MatchString(page) {
		t.Error("the same signed AuthnRequest was answered twice")
	}
}

// ===========================================================================
// Held up: attacks that already failed during the review.

// Held up: ACS URLs/indexes not registered for the SP never get a response.
func TestSAMLSecurity_ACSSubstitutionRefused(t *testing.T) {
	e := setup(t)
	const other, otherACS = "https://other.test/sp", "https://other.test/acs"
	secAddSAMLClient(t, e, e.realm, secWiki, secWikiACS, store.NameIDEmail, "")
	secAddSAMLClient(t, e, e.realm, other, otherACS, store.NameIDEmail, "")
	sp := secSP(t, e, "lab", secWiki, secWikiACS)
	c := secLoggedIn(t, e)
	cases := map[string]func(*saml.AuthnRequest){
		"attacker ACS":     func(r *saml.AuthnRequest) { r.AssertionConsumerServiceURL = "https://attacker.test/acs" },
		"other SP's ACS":   func(r *saml.AuthnRequest) { r.AssertionConsumerServiceURL = otherACS },
		"ACS prefix trick": func(r *saml.AuthnRequest) { r.AssertionConsumerServiceURL = secWikiACS + ".attacker.test" },
		"ACS case change":  func(r *saml.AuthnRequest) { r.AssertionConsumerServiceURL = strings.ToUpper(secWikiACS) },
		"unknown index":    func(r *saml.AuthnRequest) { r.AssertionConsumerServiceURL = ""; r.AssertionConsumerServiceIndex = "7" },
		"bad index+bad URL": func(r *saml.AuthnRequest) {
			r.AssertionConsumerServiceIndex = "7"
			r.AssertionConsumerServiceURL = "https://attacker.test/"
		},
		"javascript ACS URL": func(r *saml.AuthnRequest) { r.AssertionConsumerServiceURL = "javascript:alert(1)" },
	}
	for name, mut := range cases {
		u, _ := secRedirect(t, sp, "", mut)
		_, page := secGet(t, c, u)
		if r := secParse(t, page); r != nil && r.Destination != secWikiACS {
			t.Errorf("%s: response sent to %q", name, r.Destination)
		}
	}
}

// Held up: wrong Destination, unknown SPs, OIDC client IDs and SPs of other
// realms are refused.
func TestSAMLSecurity_SPLookupAndDestination(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	other, err := e.st.CreateRealm(ctx, "other", "Other")
	if err != nil {
		t.Fatal(err)
	}
	const foreign, foreignACS = "https://foreign.test/sp", "https://foreign.test/acs"
	secAddSAMLClient(t, e, other, foreign, foreignACS, store.NameIDEmail, "")
	secAddSAMLClient(t, e, e.realm, secWiki, secWikiACS, store.NameIDEmail, "")
	c := secLoggedIn(t, e)

	sp := secSP(t, e, "lab", secWiki, secWikiACS)
	u, _ := secRedirect(t, sp, "", func(r *saml.AuthnRequest) { r.Destination = "https://elsewhere.test/sso" })
	u = e.ts.URL + "/realms/lab/protocol/saml" + u[strings.Index(u, "?"):]
	if _, page := secGet(t, c, u); samlFormRe.MatchString(page) {
		t.Error("request with a wrong Destination answered")
	}
	for _, id := range []string{"homelab-oidc", foreign, "https://unknown.test/"} {
		acs := foreignACS
		if id == "homelab-oidc" {
			acs = appRedirect
		}
		sp := secSP(t, e, "lab", id, acs)
		u, _ := secRedirect(t, sp, "", nil)
		if _, page := secGet(t, c, u); samlFormRe.MatchString(page) {
			t.Errorf("SP %q answered in realm lab", id)
		}
	}
	// A lab session does not log the user into an SP of another realm.
	osp := secSP(t, e, "other", foreign, foreignACS)
	u, _ = secRedirect(t, osp, "", nil)
	resp, page := secGet(t, c, u)
	if samlFormRe.MatchString(page) || !strings.Contains(resp.Request.URL.Path, "/realms/other/login") {
		t.Errorf("lab session used for realm other (at %s)", resp.Request.URL)
	}
}

// Held up: disabled users and ended sessions get no assertion.
func TestSAMLSecurity_DisabledUserAndEndedSession(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	secAddSAMLClient(t, e, e.realm, secWiki, secWikiACS, store.NameIDEmail, "")
	sp := secSP(t, e, "lab", secWiki, secWikiACS)

	c := secLoggedIn(t, e)
	tsURL, _ := url.Parse(e.ts.URL)
	for _, ck := range c.Jar.Cookies(tsURL) {
		if ck.Name == e.srv.sessionCookieName(e.realm) {
			_ = e.st.EndSession(ctx, store.HashToken(ck.Value))
		}
	}
	u, _ := secRedirect(t, sp, "", nil)
	if _, page := secGet(t, c, u); samlFormRe.MatchString(page) {
		t.Error("ended session got an assertion")
	}

	c = secLoggedIn(t, e)
	alice, _ := e.st.UserByUsername(ctx, e.realm.ID, "alice")
	alice.Disabled = true
	if err := e.st.UpdateUser(ctx, alice); err != nil {
		t.Fatal(err)
	}
	u, _ = secRedirect(t, sp, "", nil)
	if _, page := secGet(t, c, u); samlFormRe.MatchString(page) {
		t.Error("disabled user got an assertion")
	}
}

// Held up: RelayState is HTML-escaped in the auto-POST form, and the
// re-encoded login return_to of a POST request stays on the SSO endpoint.
func TestSAMLSecurity_RelayStateAndReturnTo(t *testing.T) {
	e := setup(t)
	secAddSAMLClient(t, e, e.realm, secWiki, secWikiACS, store.NameIDEmail, "")
	sp := secSP(t, e, "lab", secWiki, secWikiACS)
	const evil = `"><script>alert(1)</script><a href="`
	c := secLoggedIn(t, e)
	u, _ := secRedirect(t, sp, evil, nil)
	_, page := secGet(t, c, u)
	if !samlFormRe.MatchString(page) || strings.Contains(page, "<script>alert(1)") {
		t.Errorf("RelayState not escaped: %s", page)
	}

	req, _ := sp.MakeAuthenticationRequest(e.ts.URL+"/realms/lab/protocol/saml", saml.HTTPPostBinding, saml.HTTPPostBinding)
	doc := etree.NewDocument()
	doc.SetRoot(req.Element())
	raw, _ := doc.WriteToBytes()
	nc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := nc.PostForm(e.ts.URL+"/realms/lab/protocol/saml", url.Values{
		"SAMLRequest": {base64.StdEncoding.EncodeToString(raw)}, "RelayState": {"//evil.test/\r\nX: y"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	rt := loc.Query().Get("return_to")
	if !strings.HasPrefix(rt, "/realms/lab/protocol/saml?") {
		t.Errorf("return_to = %q", rt)
	}
	if got, ok := safeReturnTo(rt); !ok || got != rt {
		t.Errorf("return_to rejected by safeReturnTo: %q", rt)
	}
}

// Held up: IsPassive without a session gets a NoPassive error response,
// and ForceAuthn with a current IssueInstant forces a new login.
func TestSAMLSecurity_IsPassiveAndForceAuthn(t *testing.T) {
	e := setup(t)
	secAddSAMLClient(t, e, e.realm, secWiki, secWikiACS, store.NameIDEmail, "")
	sp := secSP(t, e, "lab", secWiki, secWikiACS)
	yes := true
	u, _ := secRedirect(t, sp, "", func(r *saml.AuthnRequest) { r.IsPassive = &yes })
	_, page := secGet(t, e.browser(), u)
	r := secParse(t, page)
	if r == nil || r.Assertion != nil || r.Status.StatusCode.StatusCode == nil ||
		r.Status.StatusCode.StatusCode.Value != saml.StatusNoPassive {
		t.Errorf("IsPassive without session: %s", page)
	}

	c := secLoggedIn(t, e)
	time.Sleep(1100 * time.Millisecond) // session auth time has 1s resolution
	u, _ = secRedirect(t, sp, "", func(r *saml.AuthnRequest) { r.ForceAuthn = &yes })
	resp, page := secGet(t, c, u)
	if samlFormRe.MatchString(page) || !strings.Contains(resp.Request.URL.Path, "/login") {
		t.Error("ForceAuthn did not force a login")
	}
}

// Held up: assertions and responses are signed with RSA-SHA256, the user
// without email gets no emailAddress NameID, and signed POST requests (with an
// enveloped signature) survive the login redirect.
func TestSAMLSecurity_SigningNameIDAndSignedPost(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	secAddSAMLClient(t, e, e.realm, secWiki, secWikiACS, store.NameIDEmail, "")
	sp := secSP(t, e, "lab", secWiki, secWikiACS)
	c := secLoggedIn(t, e)
	u, _ := secRedirect(t, sp, "", nil)
	_, page := secGet(t, c, u)
	r := secParse(t, page)
	if r == nil || r.Assertion == nil || r.Assertion.Signature == nil ||
		r.Assertion.Signature.SignedInfo.SignatureMethod.Algorithm != secRSASHA256 {
		t.Errorf("assertion not signed with RSA-SHA256: %s", page)
	}

	noMail := &store.User{RealmID: e.realm.ID, Username: "nomail"}
	if err := e.st.CreateUser(ctx, noMail, "nomail-password"); err != nil {
		t.Fatal(err)
	}
	c2 := e.browser()
	u, _ = secRedirect(t, sp, "", nil)
	resp, _ := c2.Get(u)
	resp = e.login(c2, resp, "lab", "nomail", "nomail-password")
	if r := secParse(t, body(t, resp)); r != nil && r.Assertion != nil {
		t.Errorf("user without email got NameID %q", r.Assertion.Subject.NameID.Value)
	}

	// Signed POST binding.
	const signedSP = "https://signed.test/sp"
	ssp, _ := secSigningSP(t, e, "lab", signedSP, "https://signed.test/acs")
	secAddSAMLClient(t, e, e.realm, signedSP, "", store.NameIDEmail, secMetadataXML(t, ssp))
	sso := e.ts.URL + "/realms/lab/protocol/saml"
	req, err := ssp.MakeAuthenticationRequest(sso, saml.HTTPPostBinding, saml.HTTPPostBinding)
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	doc.SetRoot(req.Element())
	raw, _ := doc.WriteToBytes()
	c3 := e.browser()
	resp, err = c3.PostForm(sso, url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(raw)}})
	if err != nil {
		t.Fatal(err)
	}
	resp = e.login(c3, resp, "lab", "alice", alicePW)
	if !samlFormRe.MatchString(body(t, resp)) {
		t.Error("signed POST request refused after login")
	}
	// The same request with a tampered (unsigned) copy is refused.
	tampered := bytes.Replace(raw, []byte(secWiki), []byte(secWiki), 1)
	tampered = bytes.Replace(tampered, []byte("https://signed.test/acs"), []byte("https://evil.test/acs"), 1)
	resp, _ = c3.PostForm(sso, url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(tampered)}})
	if samlFormRe.MatchString(body(t, resp)) {
		t.Error("tampered signed request answered")
	}
}

// Held up: SP metadata with DTDs (XXE, entity expansion) is not expanded.
func TestSAMLSecurity_MetadataXMLAttacks(t *testing.T) {
	xxe := `<?xml version="1.0"?><!DOCTYPE m [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>` +
		`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="&xxe;"><SPSSODescriptor/></EntityDescriptor>`
	lol := `<?xml version="1.0"?><!DOCTYPE m [<!ENTITY a "lollollollollollollollollollol">` +
		`<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]>` +
		`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="&c;"><SPSSODescriptor/></EntityDescriptor>`
	for name, doc := range map[string]string{"xxe": xxe, "billion laughs": lol} {
		if err := ValidateSPMetadata(doc, ""); err == nil {
			var ed saml.EntityDescriptor
			_ = xml.Unmarshal([]byte(doc), &ed)
			if strings.Contains(ed.EntityID, "root") || strings.Contains(ed.EntityID, "lollol") {
				t.Errorf("%s: entity expanded: %q", name, ed.EntityID)
			}
		}
	}
}
