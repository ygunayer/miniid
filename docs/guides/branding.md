# Branding the sign-in pages

Each realm can have its own display name, logo and stylesheet. They apply to the realm's sign-in, account and sign-out pages, not to the [admin pages](admin-pages.md), so a broken stylesheet cannot lock administrators out.

| Default | With custom CSS |
|---|---|
| ![Default sign-in page](../images/login.png) | ![Branded sign-in page](../images/login-branded.png) |
| ![Default sign-in page, dark mode](../images/login-dark.png) | ![Branded sign-in page, dark mode](../images/login-branded-dark.png) |

The pages follow the visitor's light or dark mode.

## Setting it up

In the browser: the realm's admin pages, **Settings**. With the CLI:

```sh
miniid realm update homelab --display-name "Home Lab" \
  --logo-url https://static.example.com/logo.svg \
  --custom-css theme.css
```

- **Display name** is the heading on every page.
- **Logo URL** must be an `http` or `https` URL; the image is shown above the heading.
- **Custom CSS** is read from the file you name. It is added after the built-in stylesheet, may be up to 64 KB, and may not contain `</style>`.

An empty value removes the logo or the CSS: `--logo-url ""`, `--custom-css ""`.

## Writing the CSS

The pages are styled with [shadcn](https://ui.shadcn.com/) theme variables, so most branding is a matter of overriding them on `:root`. The branded example above uses:

```css
:root {
  --primary: oklch(0.55 0.2 265);
  --primary-foreground: white;
  --radius: 1rem;
  --background: oklch(0.97 0.02 265);
}
@media (prefers-color-scheme: dark) {
  :root { --background: oklch(0.2 0.05 265); --card: oklch(0.25 0.05 265); }
}
.realm-card { box-shadow: 0 20px 50px rgb(40 40 120 / 0.25); }
body { font-family: Georgia, serif; }
```

Useful variables:

| Variable | Styles |
|---|---|
| `--background`, `--foreground` | Page background and text |
| `--card`, `--card-foreground` | The sign-in card |
| `--primary`, `--primary-foreground` | The main button |
| `--muted-foreground` | Secondary text |
| `--border`, `--input`, `--ring` | Borders, input borders, focus ring |
| `--destructive` | Error messages |
| `--radius` | Corner rounding |

Put dark-mode values in a `prefers-color-scheme: dark` media query, as above; without one, your light colours apply in both modes. The page body has the class `realm`, the card `realm-card` and the logo `logo`, for anything the variables do not cover. For another typeface, set `font-family` on `body`.

## Limits

The pages' Content Security Policy keeps branding to styling:

- Stylesheets and fonts load from miniid only, so `@import` and web fonts from other hosts do not work. Use fonts installed on visitors' devices, or a font stack.
- Images, including `background-image` and the logo, may come from any host.
- No scripts: the CSS is the only customization.
