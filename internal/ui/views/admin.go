package views

import (
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/selgesel/miniid/internal/store"
)

// The realm admin pages: a realm's administrators manage its users, clients
// and settings at /realms/{realm}/admin.

// AdminUsers is the user list.
type AdminUsers struct {
	Users []*store.User
}

// UserForm is the new-user and edit-user page. User holds the values shown
// (the stored user, or what was submitted when it was refused).
type UserForm struct {
	User *store.User
	New  bool
	// Self is set when administrators edit their own account: they cannot
	// remove their own admin flag, disable or delete themselves.
	Self bool
}

// AdminClients is the client list.
type AdminClients struct {
	Clients []*store.Client
}

// ClientForm is the new-client and edit-client page.
type ClientForm struct {
	Client *store.Client
	New    bool
	// Public is the "public client" choice on the new-client form.
	Public bool
	// Secret is set once, right after the client was created or its secret
	// rotated.
	Secret string
}

// SettingsForm is the realm settings page. Lifetimes are in seconds.
type SettingsForm struct {
	DisplayName string
	LoginWith   string
	LogoURL     string
	CustomCSS   string
	AccessTTL   int64
	RefreshTTL  int64
	SessionTTL  int64
}

// SettingsFromRealm fills the form from the stored realm.
func SettingsFromRealm(r *store.Realm) SettingsForm {
	return SettingsForm{DisplayName: r.DisplayName, LoginWith: r.LoginWith, LogoURL: r.LogoURL, CustomCSS: r.CustomCSS,
		AccessTTL: int64(r.AccessTokenTTL / time.Second), RefreshTTL: int64(r.RefreshTokenTTL / time.Second),
		SessionTTL: int64(r.SessionTTL / time.Second)}
}

// AdminURL is the URL of a realm admin page; p starts with "/" or is empty.
func AdminURL(r *store.Realm, p string) string { return realmURL(r, "/admin"+p) }

func adminURL(r *store.Realm, p string) string { return AdminURL(r, p) }

// UserPath and ClientPath are the admin URLs of a user and a client. Client
// IDs can be URLs (SAML entity IDs), so they are path-escaped.
func UserPath(r *store.Realm, u *store.User) string {
	return adminURL(r, "/users/"+url.PathEscape(u.Username))
}

func ClientPath(r *store.Realm, c *store.Client) string {
	return adminURL(r, "/clients/"+url.PathEscape(c.ClientID))
}

func lines(l []string) string { return strings.Join(l, "\n") }

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

var loginModes = []struct{ Value, Label string }{
	{store.LoginUsernameOrEmail, "Username or email"},
	{store.LoginUsername, "Username only"},
	{store.LoginEmail, "Email only"},
}

var nameIDModes = []struct{ Value, Label string }{
	{store.NameIDEmail, "Email address"},
	{store.NameIDUsername, "Username"},
	{store.NameIDPersistent, "Persistent ID"},
}

// Shared classes for native controls the components do not cover.
const (
	controlClass  = "border-input dark:bg-input/30 w-full min-w-0 rounded-lg border bg-transparent px-2.5 py-1.5 text-sm outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50"
	textareaClass = controlClass + " min-h-24 font-mono"
	checkboxClass = "size-4 accent-primary"
)
