# Laravel Go Socialite

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-socialite?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-socialite/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-socialite/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-socialite/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-socialite?style=flat-square)](LICENSE.md)

Account linking and ready-made login routes on top of the [social login](https://go.laravel.com) of Laravel for Go (`go.laravel.com/auth/social`): a `social_accounts` table that links each provider account to a user with its encrypted tokens, a resolver that finds or registers the user, and redirect/callback handlers that log them in.

Go take on [jeffersongoncalves/laravel-socialite](https://github.com/jeffersongoncalves/laravel-socialite). The PHP package needed laravel/socialite; here the framework's `auth/social` does the OAuth part (Google, GitHub, Microsoft and any provider you register).

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-socialite
```

```go
import "github.com/jeffersongoncalves/laravel-go-socialite"

laravel.Options{
	Packages: []laravel.Package{socialite.New()}, // the social_accounts migration (needs users)
}
```

Configure the providers as the framework's [social login guide](https://go.laravel.com) says (`GOOGLE_CLIENT_ID`, ...). Your web routes need `auth.Session[User]` (in the web middleware group or around these routes).

## Usage

```go
func Web(route *routing.Router, cfg *config.Config) {
	route.Middleware(auth.RedirectIfAuthenticated{}).Group(func(route *routing.Router) {
		socialite.Routes(route, socialite.Options[models.User]{
			Providers: map[social.Provider]social.Options{social.Google: {}, social.GitHub: {Scopes: []string{"read:org"}}}, // nil = any registered provider
			Registration: true,
			CreateUser: func(ctx context.Context, p *social.Profile) (*models.User, error) {
				u := models.User{Name: cmp.Or(p.Name, p.Nickname), Email: p.VerifiedEmail()}
				return &u, model.Create(ctx, &u)
			},
			Allow: func(r *web.Request, u *models.User) bool { return u.Active },
			Home:  "/dashboard", LoginURL: "/login",
		})
	})
}
```

`Routes` adds `GET /auth/{provider}/redirect` and `/auth/{provider}/callback`. The callback:

1. asks `auth/social` for the profile (a denied, stale or failed login goes back to `LoginURL` with a message flashed under `status`);
2. resolves the user: the linked account first, then a user whose email the provider **verified**, then `CreateUser` when `Registration` is on (`ResolveUser` replaces all of this);
3. refuses users `Allow` rejects, links the provider account (storing the access and refresh tokens encrypted) and logs the user in with "remember me";
4. redirects to the intended URL or `Home`.

The pieces work alone too:

```go
user, err := socialite.Resolve(ctx, profile, opts)
err = socialite.Link(ctx, user.ID, profile)
user, err = socialite.Find[models.User](ctx, profile)   // nil when not linked
accounts, err := socialite.Accounts(ctx, user.ID)        // Token.Value holds the decrypted token
err = socialite.Unlink(ctx, user.ID, social.GitHub)
```

## Differences from the PHP package

- Only provider-verified emails link an existing user (the PHP package trusted any email).
- Users need integer ids (the PHP table's `user_id` is a `foreignId`).
- Registration needs `CreateUser`: Go has no generic `forceFill`.
- Errors come back as `error`.

## Testing

```bash
go test ./...
```

## License

MIT. See [LICENSE.md](LICENSE.md).
