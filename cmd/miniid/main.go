// Command miniid is a small OIDC and SAML identity provider backed by SQLite.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"github.com/selgesel/miniid/internal/config"
	"github.com/selgesel/miniid/internal/server"
	"github.com/selgesel/miniid/internal/store"
	"github.com/selgesel/miniid/internal/version"
)

const usage = `miniid: a minimal OIDC and SAML identity provider

Usage:
  miniid serve
  miniid healthcheck
  miniid version
  miniid generate api-key | encryption-key | env | secret [--bytes N] | password [--length N]
  miniid realm   create NAME [--display-name TEXT] [--login-with MODE] | list | delete NAME
                 update NAME [--display-name TEXT] [--login-with username|email|username_or_email]
                             [--logo-url URL] [--custom-css FILE]
                 rotate-key NAME
  miniid client  create --realm R --client-id ID --name TEXT [--protocol oidc|saml]
                        [--redirect-uri URI ...] [--post-logout-uri URI ...] [--public]
                        [--saml-metadata FILE] [--nameid email|username|persistent]
                        [--saml-attributes username,email,name,groups|none]
                 update --realm R ID [--name TEXT] [--redirect-uri URI ...] [--post-logout-uri URI ...]
                        [--saml-metadata FILE] [--nameid MODE] [--saml-attributes LIST]
                 list --realm R | delete --realm R ID | rotate-secret --realm R ID
  miniid user    create --realm R --username U [--email E] [--first-name F] [--last-name L]
                        [--groups a,b] [--admin]
                 update --realm R USERNAME [--email E] [--first-name F] [--last-name L]
                        [--groups a,b] [--admin=true|false] [--disabled=true|false]
                 list --realm R | passwd --realm R USERNAME | delete --realm R USERNAME
                 logout --realm R USERNAME   (end sessions, revoke refresh tokens)

Configuration comes from environment variables, read from .env in the
current directory when present (see .env.example). "serve" starts the
server and "generate" prints random keys and passwords without needing any
configuration. All other commands talk to the server's management API on
127.0.0.1:$MINIID_MANAGEMENT_PORT using $MINIID_MANAGEMENT_API_KEY, so the
server must be running.

--admin makes a user an administrator of their realm: they can manage its
users, clients and settings at /realms/REALM/admin on the HTTP port.

Passwords are read from the terminal, or from the first line of stdin when piped.
For update commands, only the flags given are changed; --logo-url "" and
--custom-css "" clear the logo and the custom CSS.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = cmdServe(os.Args[2:])
	case "realm":
		err = cmdRealm(os.Args[2:])
	case "client":
		err = cmdClient(os.Args[2:])
	case "user":
		err = cmdUser(os.Args[2:])
	case "healthcheck":
		err = cmdHealthcheck()
	case "generate":
		err = cmdGenerate(os.Args[2:])
	case "version", "--version":
		fmt.Println(version.String())
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		err = fmt.Errorf("unknown command %q\n\n%s", os.Args[1], usage)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// parse parses flags that may appear before or after positional arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// ---- serve ----

func cmdServe(args []string) error {
	if len(args) > 0 {
		return errors.New("serve takes no arguments; configure it with MINIID_* environment variables or .env")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if err := cfg.ValidateServe(); err != nil {
		return fmt.Errorf("invalid configuration (set these in the environment or .env):\n%w", err)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if old := config.SetRemovedVariables(); len(old) > 0 {
		log.Warn("these settings are no longer used and are ignored; remove them", "variables", strings.Join(old, ", "))
	}
	if cfg.PublicURL.Scheme != "https" {
		log.Warn("MINIID_PUBLIC_URL is not https: cookies are not marked Secure; use https outside local testing")
	}
	st, err := store.Open(cfg.DBPath, cfg.EncryptionKey)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv, err := server.New(st, server.Config{PublicURL: cfg.PublicURL, TrustProxy: cfg.TrustProxy}, log)
	if err != nil {
		return err
	}
	go srv.Run(ctx)

	servers := []*http.Server{
		newHTTPServer(cfg.HTTPAddr(), srv.Handler()),
		newHTTPServer(net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.ManagementPort)), srv.ManagementHandler(cfg.ManagementAPIKey)),
	}

	errc := make(chan error, len(servers))
	for _, hs := range servers {
		ln, err := net.Listen("tcp", hs.Addr)
		if err != nil {
			return err
		}
		go func() { errc <- hs.Serve(ln) }()
	}
	log.Info("miniid listening", "version", version.Version, "http", servers[0].Addr, "public_url", cfg.PublicURL.String(), "db", cfg.DBPath)
	log.Info("management API listening", "addr", servers[1].Addr)
	if realms, err := st.ListRealms(ctx); err == nil {
		names := make([]string, len(realms))
		for i, r := range realms {
			names[i] = r.Name
		}
		if len(names) == 0 {
			log.Warn("no realms yet: create one with `miniid realm create NAME`")
		} else {
			log.Info("realms", "names", strings.Join(names, ", "))
		}
	}
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, hs := range servers {
		_ = hs.Shutdown(shutdown)
	}
	return nil
}

func newHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

// cmdHealthcheck exits 0 if the management port answers /healthz. It exists
// for container health checks, since the runtime image has no curl or wget.
func cmdHealthcheck() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	c := &http.Client{Timeout: 5 * time.Second}
	resp, err := c.Get(cfg.HealthURL())
	if err != nil {
		return fmt.Errorf("unhealthy: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unhealthy: %s returned %s", cfg.HealthURL(), resp.Status)
	}
	return nil
}

// ---- realm ----

func cmdRealm(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: miniid realm create|update|list|delete|rotate-key")
	}
	fs := flag.NewFlagSet("realm "+args[0], flag.ContinueOnError)
	display := fs.String("display-name", "", "name shown on the login page")
	loginWith := fs.String("login-with", "", "what users sign in with: username, email or username_or_email")
	logo := fs.String("logo-url", "", "http(s) URL of the logo shown on the login page (\"\" to remove)")
	cssFile := fs.String("custom-css", "", "file with CSS for the login pages (\"\" to remove)")
	pos, err := parse(fs, args[1:])
	if err != nil {
		return err
	}
	api, err := newAPI()
	if err != nil {
		return err
	}
	switch args[0] {
	case "create":
		if len(pos) != 1 {
			return errors.New("usage: miniid realm create NAME")
		}
		var r realmDTO
		if err := api.do("POST", "/api/realms", realmDTO{Name: pos[0], DisplayName: *display, LoginWith: *loginWith}, &r); err != nil {
			return err
		}
		fmt.Printf("created realm %s (sign in with: %s)\nissuer: %s\n", r.Name, r.LoginWith, r.Issuer)
	case "update":
		if len(pos) != 1 {
			return errors.New("usage: miniid realm update NAME [--display-name TEXT] [--login-with MODE] [--logo-url URL] [--custom-css FILE]")
		}
		patch := map[string]any{}
		var readErr error
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "display-name":
				patch["display_name"] = *display
			case "login-with":
				patch["login_with"] = *loginWith
			case "logo-url":
				patch["logo_url"] = *logo
			case "custom-css":
				css := ""
				if *cssFile != "" {
					b, err := os.ReadFile(*cssFile)
					if err != nil {
						readErr = err
					}
					css = string(b)
				}
				patch["custom_css"] = css
			}
		})
		if readErr != nil {
			return readErr
		}
		if len(patch) == 0 {
			return errors.New("nothing to update; pass --display-name, --login-with, --logo-url or --custom-css")
		}
		var r realmDTO
		if err := api.do("PATCH", "/api/realms/"+seg(pos[0]), patch, &r); err != nil {
			return err
		}
		fmt.Printf("updated realm %s (sign in with: %s)\n", r.Name, r.LoginWith)
	case "list":
		var realms []realmDTO
		if err := api.do("GET", "/api/realms", nil, &realms); err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tDISPLAY NAME\tSIGN IN WITH\tISSUER")
		for _, r := range realms {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.Name, r.DisplayName, r.LoginWith, r.Issuer)
		}
		tw.Flush()
	case "delete":
		if len(pos) != 1 {
			return errors.New("usage: miniid realm delete NAME")
		}
		if err := api.do("DELETE", "/api/realms/"+seg(pos[0]), nil, nil); err != nil {
			return err
		}
		fmt.Printf("deleted realm %s\n", pos[0])
	case "rotate-key":
		if len(pos) != 1 {
			return errors.New("usage: miniid realm rotate-key NAME")
		}
		if err := api.do("POST", "/api/realms/"+seg(pos[0])+"/rotate-key", nil, nil); err != nil {
			return err
		}
		fmt.Printf("rotated the signing key of realm %s; the previous key stays published for OIDC.\n"+
			"SAML service providers need the new IdP metadata.\n", pos[0])
	default:
		return fmt.Errorf("unknown realm command %q", args[0])
	}
	return nil
}

// ---- client ----

func cmdClient(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: miniid client create|update|list|delete|rotate-secret")
	}
	fs := flag.NewFlagSet("client "+args[0], flag.ContinueOnError)
	realm := fs.String("realm", "", "realm name")
	clientID := fs.String("client-id", "", "OIDC client ID or SAML SP entity ID")
	protocol := fs.String("protocol", store.ProtocolOIDC, "oidc or saml")
	name := fs.String("name", "", "display name (required on create)")
	public := fs.Bool("public", false, "public OIDC client (no secret, PKCE required)")
	metadata := fs.String("saml-metadata", "", "path to the SP metadata XML")
	nameID := fs.String("nameid", store.NameIDEmail, "SAML NameID: email, username or persistent")
	attrs := fs.String("saml-attributes", "", "comma-separated SAML attribute groups to send: username,email,name,groups (default all; \"none\" for none)")
	var redirects, postLogout multi
	fs.Var(&redirects, "redirect-uri", "OIDC redirect URI or SAML ACS URL (repeatable)")
	fs.Var(&postLogout, "post-logout-uri", "OIDC post-logout redirect URI (repeatable)")
	pos, err := parse(fs, args[1:])
	if err != nil {
		return err
	}
	if *realm == "" {
		return errors.New("--realm is required")
	}
	if args[0] == "create" && strings.TrimSpace(*name) == "" {
		return errors.New("--name is required: the client's display name")
	}
	if args[0] == "update" && isSet(fs, "name") && strings.TrimSpace(*name) == "" {
		return errors.New("--name cannot be empty")
	}
	api, err := newAPI()
	if err != nil {
		return err
	}
	base := "/api/realms/" + seg(*realm) + "/clients"
	idArg := func() (string, error) {
		if len(pos) == 1 {
			return pos[0], nil
		}
		if *clientID != "" {
			return *clientID, nil
		}
		return "", errors.New("give the client ID")
	}

	switch args[0] {
	case "create":
		in := clientDTO{ClientID: *clientID, Protocol: *protocol, Name: *name, Public: *public,
			RedirectURIs: redirects, PostLogoutRedirectURIs: postLogout, SAMLNameID: *nameID}
		if *protocol != store.ProtocolSAML {
			in.SAMLNameID = ""
		} else if *attrs != "" {
			list := attrList(*attrs)
			in.SAMLAttributes = &list
		}
		if *metadata != "" {
			b, err := os.ReadFile(*metadata)
			if err != nil {
				return err
			}
			in.SAMLMetadata = string(b)
		}
		var c clientDTO
		if err := api.do("POST", base, in, &c); err != nil {
			return err
		}
		fmt.Printf("created %s client %s in realm %s\n", c.Protocol, c.ClientID, *realm)
		if c.Secret != "" {
			fmt.Printf("client secret: %s\n(shown only once)\n", c.Secret)
		}
	case "update":
		id, err := idArg()
		if err != nil {
			return err
		}
		patch := map[string]any{}
		var readErr error
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "name":
				patch["name"] = *name
			case "redirect-uri":
				patch["redirect_uris"] = []string(redirects)
			case "post-logout-uri":
				patch["post_logout_redirect_uris"] = []string(postLogout)
			case "nameid":
				patch["saml_nameid"] = *nameID
			case "saml-attributes":
				patch["saml_attributes"] = attrList(*attrs)
			case "saml-metadata":
				b, err := os.ReadFile(*metadata)
				if err != nil {
					readErr = err
				}
				patch["saml_metadata"] = string(b)
			}
		})
		if readErr != nil {
			return readErr
		}
		if len(patch) == 0 {
			return errors.New("nothing to update; pass the settings to change")
		}
		var c clientDTO
		if err := api.do("PATCH", base+"/"+seg(id), patch, &c); err != nil {
			return err
		}
		fmt.Printf("updated %s client %s\n", c.Protocol, c.ClientID)
	case "list":
		var clients []clientDTO
		if err := api.do("GET", base, nil, &clients); err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "CLIENT ID\tPROTOCOL\tTYPE\tREDIRECT / ACS URIS")
		for _, c := range clients {
			typ := "-"
			if c.Protocol == store.ProtocolOIDC {
				typ = map[bool]string{true: "public", false: "confidential"}[c.Public]
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", c.ClientID, c.Protocol, typ, strings.Join(c.RedirectURIs, " "))
		}
		tw.Flush()
	case "delete":
		id, err := idArg()
		if err != nil {
			return err
		}
		if err := api.do("DELETE", base+"/"+seg(id), nil, nil); err != nil {
			return err
		}
		fmt.Printf("deleted client %s\n", id)
	case "rotate-secret":
		id, err := idArg()
		if err != nil {
			return err
		}
		var c clientDTO
		if err := api.do("POST", base+"/"+seg(id)+"/secret", nil, &c); err != nil {
			return err
		}
		fmt.Printf("new client secret for %s: %s\n(shown only once)\n", c.ClientID, c.Secret)
	default:
		return fmt.Errorf("unknown client command %q", args[0])
	}
	return nil
}

// ---- user ----

func cmdUser(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: miniid user create|update|list|passwd|logout|delete")
	}
	fs := flag.NewFlagSet("user "+args[0], flag.ContinueOnError)
	realm := fs.String("realm", "", "realm name")
	username := fs.String("username", "", "username")
	email := fs.String("email", "", "email address")
	first := fs.String("first-name", "", "first name")
	last := fs.String("last-name", "", "last name")
	groups := fs.String("groups", "", "comma-separated groups")
	disabled := fs.Bool("disabled", false, "disable the user")
	admin := fs.Bool("admin", false, "make the user an administrator of the realm (its admin pages)")
	verified := fs.Bool("email-verified", true, "mark the email address as verified")
	pos, err := parse(fs, args[1:])
	if err != nil {
		return err
	}
	if *realm == "" {
		return errors.New("--realm is required")
	}
	api, err := newAPI()
	if err != nil {
		return err
	}
	base := "/api/realms/" + seg(*realm) + "/users"
	nameArg := func() (string, error) {
		if len(pos) == 1 {
			return pos[0], nil
		}
		if *username != "" {
			return *username, nil
		}
		return "", errors.New("give the username")
	}
	splitGroups := func() []string {
		var out []string
		for _, g := range strings.Split(*groups, ",") {
			if g = strings.TrimSpace(g); g != "" {
				out = append(out, g)
			}
		}
		return out
	}

	switch args[0] {
	case "create":
		pw, err := readPassword()
		if err != nil {
			return err
		}
		in := userDTO{Username: *username, Email: *email, EmailVerified: *verified && *email != "", FirstName: *first,
			LastName: *last, Groups: splitGroups(), Disabled: *disabled, IsAdmin: *admin, Password: pw}
		var u userDTO
		if err := api.do("POST", base, in, &u); err != nil {
			return err
		}
		fmt.Printf("created user %s in realm %s\n", u.Username, *realm)
	case "update":
		name, err := nameArg()
		if err != nil {
			return err
		}
		// Send only the flags that were given.
		patch := map[string]any{}
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "email":
				patch["email"] = *email
			case "email-verified":
				patch["email_verified"] = *verified
			case "first-name":
				patch["first_name"] = *first
			case "last-name":
				patch["last_name"] = *last
			case "groups":
				patch["groups"] = nonNilList(splitGroups())
			case "disabled":
				patch["disabled"] = *disabled
			case "admin":
				patch["is_admin"] = *admin
			}
		})
		if len(patch) == 0 {
			return errors.New("nothing to update; pass at least one field flag")
		}
		var u userDTO
		if err := api.do("PATCH", base+"/"+seg(name), patch, &u); err != nil {
			return err
		}
		fmt.Printf("updated user %s\n", u.Username)
	case "list":
		var users []userDTO
		if err := api.do("GET", base, nil, &users); err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "USERNAME\tEMAIL\tGROUPS\tFLAGS")
		for _, u := range users {
			var flags []string
			if u.IsAdmin {
				flags = append(flags, "admin")
			}
			if u.Disabled {
				flags = append(flags, "disabled")
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", u.Username, u.Email, strings.Join(u.Groups, ","), strings.Join(flags, ","))
		}
		tw.Flush()
	case "passwd":
		name, err := nameArg()
		if err != nil {
			return err
		}
		pw, err := readPassword()
		if err != nil {
			return err
		}
		if err := api.do("PUT", base+"/"+seg(name)+"/password", map[string]string{"password": pw}, nil); err != nil {
			return err
		}
		fmt.Printf("password changed for %s; their sessions were ended\n", name)
	case "delete":
		name, err := nameArg()
		if err != nil {
			return err
		}
		if err := api.do("DELETE", base+"/"+seg(name), nil, nil); err != nil {
			return err
		}
		fmt.Printf("deleted user %s\n", name)
	case "logout":
		name, err := nameArg()
		if err != nil {
			return err
		}
		if err := api.do("POST", base+"/"+seg(name)+"/logout", nil, nil); err != nil {
			return err
		}
		fmt.Printf("ended the sessions of %s and revoked their refresh tokens\n", name)
	default:
		return fmt.Errorf("unknown user command %q", args[0])
	}
	return nil
}

func nonNilList(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

func readPassword() (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return "", errors.New("no password on stdin")
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	fmt.Fprint(os.Stderr, "Password: ")
	a, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	fmt.Fprint(os.Stderr, "Repeat password: ")
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if string(a) != string(b) {
		return "", errors.New("passwords do not match")
	}
	return string(a), nil
}

// attrList parses --saml-attributes: comma-separated groups, or "none".
func attrList(s string) []string {
	list := []string{}
	if s == "none" {
		return list
	}
	for _, a := range strings.Split(s, ",") {
		if a = strings.TrimSpace(a); a != "" {
			list = append(list, a)
		}
	}
	return list
}

// isSet reports whether the flag was given on the command line.
func isSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}
