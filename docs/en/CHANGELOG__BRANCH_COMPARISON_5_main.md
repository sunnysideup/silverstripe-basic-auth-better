# Breaking changes: 5 -> main

Compared: `5` (5a01258) -> `main` (fb64e81), generated 2026-12-07.

## Summary

`main` requires PHP 8.4 and Silverstripe 6 (admin 3), and changes several defaults of the generated `.htaccess` and basic auth behaviour (htpasswd path, redirect type, HSTS, legit sub domains, CLI handling).

## Breaking changes

### PHP

- `AddOrRemoveBasicAuth`: default `htpasswd_path` changed from `/var/www/html` to `/container/application`. If you did not set it in YAML, the `.htpasswd` file and the `Require expr ! -f` path in `.htaccess` move. Fix: set `htpasswd_path` explicitly.
- `AddOrRemoveBasicAuth`: default `legit_sub_domains` changed from `[]` to `['test', 'staging', 'dev']`. These sub domains are now treated as legit (no canonical redirect). Fix: set the config to `[]` to restore the old behaviour.
- `AddOrRemoveBasicAuth`: when basic auth is disabled, `.htaccess` files are now updated on any CLI run, not only in dev mode (`Director::isDev() &&` removed). Running `dev/build` or CLI in live mode may now rewrite `.htaccess` files.
- `AddOrRemoveBasicAuth`: generated `.htaccess` changes:
  - HTTPS and canonical (www / non-www) redirects now use 302 instead of 301 (caching and SEO behaviour changes).
  - HSTS header is no longer sent on dev hosts (wrapped in an `<If>` using the dev exclusions).
  - A new section "7. EXTRA RULES" was added and the index.php rule is now section 8.
  - Loopback IPs (127.0.0.1, ::1) are still excluded by default, but can be turned off with the new `excluded_from_basic_auth_loopback`. With it set to false and no other IPs, no `Require ip` line is written.
- Removed the private method `wwwVsNonWww()`. It only matters if you used reflection or a subclass-copied call (unconfirmed).

### Configuration

- New config `excluded_from_basic_auth_loopback` (default true) and `extra_htaccess_lines` (default `[]`). Defaults keep the old behaviour. No action unless you want to use them.

### Composer

- PHP `^8.4` is now required.
- `silverstripe/framework` `^4.0 || ^5.0` -> `^6.0`. Silverstripe 4 and 5 sites cannot use this branch.
- `silverstripe/admin` `^1.0 || ^2.0` -> `^3.0`.
- Removed dev requirements (phpunit, phpcs, standards, ideannotator, phpstan extension-installer, sswebpack_engine_only) and the `extra.expose` of `client/dist`. Only matters when developing this module.
