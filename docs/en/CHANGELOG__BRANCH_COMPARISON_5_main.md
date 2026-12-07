# Breaking changes: 5 -> main

Compared: `5` (5a01258) -> `main` (852dbfb), generated 2026-12-07.

## Summary

The `main` branch requires PHP 8.4 and Silverstripe 6 (framework ^6.0, admin ^3.0). It also changes several defaults of the generated `.htaccess` and basic-auth behaviour.

## Breaking changes

### PHP

- `AddOrRemoveBasicAuth`: the private method `wwwVsNonWww()` was removed. It was private, so only subclasses or reflection users are affected (unconfirmed).
- `AddOrRemoveBasicAuth`: in the disabled case, the `.htaccess` files are now updated on every CLI run. Before, this only happened in dev mode on the CLI. Expect `.htaccess` files to be rewritten on live servers during `dev/build` / CLI runs when basic auth is disabled.
- `AddOrRemoveBasicAuth`: the generated `.htaccess` now ends with the new section "8. REDIRECT EVERYTHING..." (renumbered). The new section 7 holds your extra rules. Anything that parsed or matched the old section comments will break.

### Configuration

- `AddOrRemoveBasicAuth.htpasswd_path` default changed from `/var/www/html` to `/container/application`. If you relied on the default, set `htpasswd_path` explicitly, or the `.htpasswd` file is written to a different place and protection may not apply.
- `AddOrRemoveBasicAuth.legit_sub_domains` default changed from `[]` to `['test', 'staging', 'dev']`. These subdomains are now treated as legit and will not be canonical-redirected. Set `legit_sub_domains: []` to keep the old behaviour.
- All generated HTTPS and canonical (www / non-www) redirects changed from 301 to 302. Browsers and crawlers will no longer cache these permanently, which can affect SEO and caching behaviour.
- The HSTS header (`Strict-Transport-Security`) is no longer sent for hosts matching the dev exclusions list (local dev hosts). Previously it was sent for all hosts.
- The `Require ip` line is now left out when there are no excluded IPs. New config `excluded_from_basic_auth_loopback` (default `true`) controls whether 127.0.0.1 / ::1 skip the login. The default keeps the old behaviour, but you can now disable it.
- New config `extra_htaccess_lines` (default `[]`) is injected before the index.php rewrite. Nothing breaks unless you add a custom `.htaccess` template that conflicts with the `# EXTRA RULES HERE` marker. Any custom base template without this marker silently ignores the setting (unconfirmed).

### Composer

- PHP is now required to be `^8.4` (new requirement).
- `silverstripe/framework` changed from `^4.0 || ^5.0` to `^6.0`. Silverstripe 4 and 5 are no longer supported.
- `silverstripe/admin` changed from `^1.0 || ^2.0` to `^3.0`.
- All `require-dev` packages were removed (phpunit, php_codesniffer, silverstripe/standards, ideannotator, phpstan extension-installer, sswebpack_engine_only). The `extra.expose` entry for `client/dist` was also removed. Projects relying on these dev tools via this module must require them directly.
