// Package socialite adds account linking and ready-made login routes to the social login of
// Laravel for Go (go.laravel.com/auth/social): a social_accounts table that links each provider
// account to a user (with its encrypted tokens), a resolver that finds or registers the user, and
// redirect/callback handlers that log them in.
//
// A Go take on jeffersongoncalves/laravel-socialite (which needed laravel/socialite; here the
// framework's auth/social does the OAuth part).
package socialite

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/auth/social"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"
)

// Account links a provider account to a user.
type Account struct {
	ID           int64                    `json:"id"`
	UserID       int64                    `json:"user_id"`
	Provider     social.Provider          `json:"provider"`
	ProviderID   string                   `json:"provider_id"`
	Token        *crypt.Encrypted[string] `json:"-"`
	RefreshToken *crypt.Encrypted[string] `json:"-"`
	CreatedAt    time.Time                `json:"created_at"`
	UpdatedAt    time.Time                `json:"updated_at"`
}

func (Account) TableName() string { return "social_accounts" }

// Migrations creates the social_accounts table, as the PHP package does. It needs a users table.
var Migrations = []db.Migration{{Name: "2026_12_12_800000_create_social_accounts_table", Run: func(ctx context.Context) error {
	return schema.Create(ctx, "social_accounts", func(t *schema.Blueprint) {
		t.ID()
		t.ForeignID("user_id").Constrained().CascadeOnDelete()
		t.String("provider")
		t.String("provider_id")
		t.Text("token").Nullable()
		t.Text("refresh_token").Nullable()
		t.Timestamps()
		t.Unique("provider", "provider_id")
	})
}}}

// Package installs the migration.
type Package struct{}

// New returns the package.
func New() *Package { return &Package{} }

func (*Package) Register(app *laravel.Registrar) error {
	app.Migrations(Migrations...)
	return nil
}

// Find returns the user linked to the profile's provider account, nil when none is.
func Find[U any](ctx context.Context, p *social.Profile) (*U, error) {
	a, err := model.Query[Account]().WhereEq("provider", p.Provider).WhereEq("provider_id", p.ID).First(ctx)
	if db.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	u, err := model.Query[U]().WhereEq("id", a.UserID).First(ctx)
	if db.IsNotFound(err) {
		return nil, nil
	}
	return &u, err
}

// Link links (or re-links) the profile's provider account to userID and stores its tokens.
func Link(ctx context.Context, userID int64, p *social.Profile) error {
	values := db.Values{"user_id": userID, "token": nil, "refresh_token": nil}
	if p.Token.Access != "" {
		values["token"] = p.Token.Access
	}
	if p.Token.Refresh != "" {
		values["refresh_token"] = p.Token.Refresh
	}
	a, err := model.Query[Account]().WhereEq("provider", p.Provider).WhereEq("provider_id", p.ID).First(ctx)
	if db.IsNotFound(err) {
		a = Account{UserID: userID, Provider: p.Provider, ProviderID: p.ID}
		if err := model.Create(ctx, &a); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	return model.Update(ctx, &a, values)
}

// Accounts lists the provider accounts linked to a user.
func Accounts(ctx context.Context, userID int64) ([]Account, error) {
	return model.Query[Account]().WhereEq("user_id", userID).OrderBy("provider").Get(ctx)
}

// Unlink removes a user's link to a provider.
func Unlink(ctx context.Context, userID int64, provider social.Provider) error {
	_, err := model.Query[Account]().WhereEq("user_id", userID).WhereEq("provider", provider).Delete(ctx)
	return err
}

// Options configure Resolve and the login routes for users of type U.
type Options[U auth.Authenticatable] struct {
	// Providers lists the providers offered and their scopes and params; nil = any provider the
	// app registered (auth/social answers 404 to the others).
	Providers map[social.Provider]social.Options
	// ResolveUser replaces the lookup (linked account, then verified email).
	ResolveUser func(ctx context.Context, p *social.Profile) (*U, error)
	// Registration creates a user for an unknown profile with CreateUser.
	Registration bool
	CreateUser   func(ctx context.Context, p *social.Profile) (*U, error)
	// Allow refuses a resolved user (like Filament's canAccessPanel); nil allows everyone.
	Allow func(r *web.Request, user *U) bool
	// Home is where a login lands without an intended URL (default /dashboard), LoginURL where a
	// refused one goes back (default /login) with the reason flashed under "status".
	Home, LoginURL string
}

// Resolve finds the profile's user: the linked account first, then a user whose email the
// provider verified, then (with Registration) a new one. It returns nil when none fits.
func Resolve[U auth.Authenticatable](ctx context.Context, p *social.Profile, o Options[U]) (*U, error) {
	if o.ResolveUser != nil {
		return o.ResolveUser(ctx, p)
	}
	if u, err := Find[U](ctx, p); u != nil || err != nil {
		return u, err
	}
	// ponytail: only provider-verified emails link accounts (laravel-socialite trusted any email).
	if email := p.VerifiedEmail(); email != "" {
		u, err := model.Query[U]().WhereEq("email", email).First(ctx)
		if err == nil {
			return &u, nil
		}
		if !db.IsNotFound(err) {
			return nil, err
		}
	}
	if !o.Registration || o.CreateUser == nil {
		return nil, nil
	}
	return o.CreateUser(ctx, p)
}

// ErrNotLinkable is returned by Callback for a user whose id isn't an integer.
var ErrNotLinkable = errors.New("socialite: user ids must be integers to link social accounts")

// Messages flashed under "status" when a login is refused.
const (
	MessageFailed        = "We couldn't sign you in with that provider."
	MessageNotRegistered = "No account matches that login."
	MessageForbidden     = "You can't access this application."
)

// Redirect sends the user to the provider named by the {provider} path value.
func Redirect[U auth.Authenticatable](o Options[U]) func(*web.Request) *web.Response {
	return func(r *web.Request) *web.Response {
		provider := social.Provider(r.PathValue("provider"))
		opts, ok := o.Providers[provider]
		if o.Providers != nil && !ok {
			return web.Abort(http.StatusNotFound)
		}
		return social.RedirectWith(r, provider, opts)
	}
}

// Callback receives the user back from the provider, resolves, links and logs them in, then
// redirects to the intended URL or Home.
func Callback[U auth.Authenticatable](o Options[U]) func(*web.Request) *web.Response {
	home, login := o.Home, o.LoginURL
	if home == "" {
		home = "/dashboard"
	}
	if login == "" {
		login = "/login"
	}
	fail := func(r *web.Request, message string) *web.Response {
		r.Session().Flash("status", message)
		return web.Redirect(login)
	}
	return func(r *web.Request) *web.Response {
		provider := social.Provider(r.PathValue("provider"))
		if _, ok := o.Providers[provider]; o.Providers != nil && !ok {
			return web.Abort(http.StatusNotFound)
		}
		profile, err := social.User(r, provider)
		if err != nil {
			var pe *social.ProviderError
			if errors.Is(err, social.ErrDenied) || errors.Is(err, social.ErrInvalidState) || errors.As(err, &pe) {
				return fail(r, MessageFailed)
			}
			return web.Fail(err)
		}
		user, err := Resolve(r, profile, o)
		if err != nil {
			return web.Fail(err)
		}
		if user == nil {
			return fail(r, MessageNotRegistered)
		}
		if o.Allow != nil && !o.Allow(r, user) {
			return fail(r, MessageForbidden)
		}
		id, err := strconv.ParseInt((*user).AuthIdentifier(), 10, 64)
		if err != nil {
			return web.Fail(ErrNotLinkable)
		}
		if err := Link(r, id, profile); err != nil {
			return web.Fail(err)
		}
		if err := auth.Login(r, user, true); err != nil {
			return web.Fail(err)
		}
		return auth.RedirectIntended(home)
	}
}

// Routes adds GET /auth/{provider}/redirect and /auth/{provider}/callback, named
// socialite.redirect and socialite.callback. Add them to your web routes, in a
// RedirectIfAuthenticated group.
func Routes[U auth.Authenticatable](route *routing.Router, o Options[U]) {
	route.Get("/auth/{provider}/redirect", Redirect(o)).Name("socialite.redirect")
	route.Get("/auth/{provider}/callback", Callback(o)).Name("socialite.callback")
}
