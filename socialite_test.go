package socialite_test

import (
	"context"
	"strconv"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/auth/social"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"

	"github.com/jeffersongoncalves/laravel-go-socialite"
)

type User struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`

	RememberToken *string `json:"-"`
}

func (User) TableName() string        { return "users" }
func (u User) AuthIdentifier() string { return strconv.FormatInt(u.ID, 10) }
func (User) AuthPassword() string     { return "" }
func (u User) AuthRememberToken() string {
	if u.RememberToken == nil {
		return ""
	}
	return *u.RememberToken
}

var usersTable = db.Migration{Name: "2026_01_01_000000_create_users_table", Run: func(ctx context.Context) error {
	return schema.Create(ctx, "users", func(t *schema.Blueprint) {
		t.ID()
		t.String("name")
		t.String("email").Unique()
		t.String("remember_token").Nullable()
	})
}}

func newApp(t *testing.T, o socialite.Options[User]) *laraveltest.Client {
	t.Helper()
	return laraveltest.New(t, laravel.Options{
		Drivers:    []db.Driver{sqlite.Driver},
		Packages:   []laravel.Package{socialite.New()},
		Migrations: []db.Migration{usersTable},
		Routes: laravel.Routes{Web: func(route *routing.Router, _ *config.Config) {
			route.Middleware(auth.Session[User]{}).Group(func(route *routing.Router) {
				socialite.Routes(route, o)
				route.Get("/dashboard", func(r *web.Request) *web.Response { return web.Text("hi " + auth.ID(r)) })
			})
		}},
	}, laraveltest.Env(map[string]string{
		"DATABASE_URL": "sqlite::memory:",
		"APP_KEY":      "base64:YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=",
	}), laraveltest.RefreshDatabase)
}

func profile(id, email string, verified bool) *social.Profile {
	return &social.Profile{Provider: social.GitHub, ID: id, Name: "Ana", Email: email, EmailVerified: verified, Token: social.Token{Access: "tok-" + id}}
}

func TestLinksAnExistingUserByVerifiedEmailThenByAccount(t *testing.T) {
	client := newApp(t, socialite.Options[User]{})
	ctx := client.Context()
	ana := User{Name: "Ana", Email: "ana@example.com"}
	if err := model.Create(ctx, &ana); err != nil {
		t.Fatal(err)
	}

	// An unverified email doesn't link.
	client.FakeSocial(social.GitHub, profile("gh-1", "ana@example.com", false)).
		Get("/auth/github/callback").AssertRedirect("/login")

	client.FakeSocial(social.GitHub, profile("gh-1", "ana@example.com", true)).
		Get("/auth/github/callback").AssertRedirect("/dashboard")
	client.Get("/dashboard").AssertOK().AssertSee("hi " + ana.AuthIdentifier())

	accounts, _ := socialite.Accounts(ctx, ana.ID)
	if len(accounts) != 1 || accounts[0].Provider != social.GitHub || accounts[0].Token == nil || accounts[0].Token.Value != "tok-gh-1" {
		t.Fatalf("accounts = %+v", accounts)
	}
	// The linked account wins even when the provider email changed.
	u, err := socialite.Resolve(ctx, profile("gh-1", "new@example.com", true), socialite.Options[User]{})
	if err != nil || u == nil || u.ID != ana.ID {
		t.Fatalf("resolve = %+v, %v", u, err)
	}
	if err := socialite.Unlink(ctx, ana.ID, social.GitHub); err != nil {
		t.Fatal(err)
	}
	if u, _ := socialite.Find[User](ctx, profile("gh-1", "", false)); u != nil {
		t.Fatal("still linked")
	}
}

func TestRegistrationAllowAndProviders(t *testing.T) {
	client := newApp(t, socialite.Options[User]{
		Providers:    map[social.Provider]social.Options{social.Google: {}},
		Registration: true,
		CreateUser: func(ctx context.Context, p *social.Profile) (*User, error) {
			u := User{Name: p.Name, Email: p.VerifiedEmail()}
			return &u, model.Create(ctx, &u)
		},
		Allow: func(_ *web.Request, u *User) bool { return !strings.HasSuffix(u.Email, "@blocked.com") },
	})

	client.FakeSocial(social.Google, profile("g-1", "new@example.com", true)).
		Get("/auth/google/callback").AssertRedirect("/dashboard")
	client.AssertDatabaseHas("users", db.Values{"email": "new@example.com"})
	client.AssertDatabaseHas("social_accounts", db.Values{"provider": "google", "provider_id": "g-1"})

	client.FakeSocial(social.Google, profile("g-2", "x@blocked.com", true)).
		Get("/auth/google/callback").AssertRedirect("/login")

	client.Get("/auth/github/redirect").AssertNotFound()
	client.FakeSocialDenied(social.Google).Get("/auth/google/callback").AssertRedirect("/login")
}
