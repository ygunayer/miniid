// Package views renders miniid's HTML pages: the realm-facing login,
// account and logout pages, and each realm's admin pages. Pages are templ components built
// from the shadcn-templ components in internal/ui/components.
package views

import (
	"context"
	"html"
	"io"
	"net/url"
	"slices"
	"strings"

	"github.com/a-h/templ"

	"github.com/selgesel/miniid/internal/store"
)

// Page is what every page receives besides its own data.
type Page struct {
	Title  string
	Realm  *store.Realm // set on realm-facing pages for branding
	CSRF   string
	Error  string
	Notice string
	// Admin is the signed-in administrator, on the realm admin pages.
	Admin *store.User
}

// LoginForm is the login page's data.
type LoginForm struct {
	ReturnTo string
	Username string
}

// LogoutView is the logout confirmation page's data.
type LogoutView struct {
	User   *store.User
	Client *store.Client // nil when the request names no client
	Params url.Values    // the original request, resubmitted on confirm
}

func realmURL(r *store.Realm, p string) string { return "/realms/" + r.Name + p }

// sortedKeys gives form parameters a stable order.
func sortedKeys(v url.Values) []string {
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func pageTitle(p Page) string {
	if p.Realm != nil {
		return p.Title + " · " + p.Realm.Title()
	}
	return p.Title + " · miniid"
}

// realmCSS writes the realm's custom CSS in a <style> element carrying the
// request's CSP nonce. The store refuses CSS that could close the element;
// it is checked here again so CSS stored any other way cannot break out
// either.
func realmCSS(css string) templ.Component {
	return templ.ComponentFunc(func(ctx context.Context, w io.Writer) error {
		if css == "" || strings.Contains(strings.ToLower(css), "</style") {
			return nil
		}
		_, err := io.WriteString(w, `<style nonce="`+html.EscapeString(templ.GetNonce(ctx))+`">`+css+`</style>`)
		return err
	})
}

// signedInSuffix ends the account page's "Signed in as" line: the email in
// parentheses when there is one, then the full stop.
func signedInSuffix(email string) string {
	if email == "" {
		return "."
	}
	return " (" + email + ")."
}
