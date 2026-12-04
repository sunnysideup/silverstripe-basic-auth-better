# tl;dr

Add to .env file:

```.env
SS_BASIC_AUTH_USER=foo
SS_BASIC_AUTH_PASSWORD=bar
```

Add to your yml files:

```yml
Sunnysideup\BasicAuthBetter\AddOrRemoveBasicAuth:
    # must set!
    canonical_url: 'mysite.co.nz' # this is the live site - check if it uses www by default?!
    htpasswd_path: '/container/application'

    # nice to set, but can also use .env file - which is better but more work...
    default_user_name: 'authorisedusers' # better to set this in .env file!
    default_password: 'only' # better to set this in .env file!

    # optional
    excluded_from_basic_auth_hosts:
        - alsolive.mysite.co.nz

<<<<<<< HEAD
    # your own rules, added just before everything else is sent to index.php.
    # Example: serve a cached home page (a static file) instead of building it with PHP.
    extra_htaccess_lines:
        - 'RewriteCond %{DOCUMENT_ROOT}/cache/index.html -f'
        - 'RewriteCond %{REQUEST_METHOD} ^(GET|HEAD)$'
        - 'RewriteCond %{REQUEST_URI} ^/$'
        - 'RewriteRule ^ cache/index.html [L]'
=======
    # Requests from 127.0.0.1 / ::1 do not need to log in.
    # Set to false if a reverse proxy runs on the same server as Apache
    # (every visitor would then look like 127.0.0.1 and nobody would need to log in).
    excluded_from_basic_auth_loopback: true
>>>>>>> 7701105 (FIX: security updates)

    # only change if you really have to!
    htaccess_files:
        - 'public/.htaccess'
        - 'public/assets/.htaccess'
    htaccess_lines:
        - 'foo'




```

Then just run ?flush=all

If your site is in `test` mode (Director::isTest()), password protection will be added.
If your site is not in `test` mode then password protection will be removed.

You may also need to set:

```.env
SS_USE_BASIC_AUTH=false
```

If you do not want to use it, you can set:

```.env
SS_BASIC_AUTH_USER="anything"
SS_BASIC_AUTH_PASSWORD=""
```

or use the yml options above.

## Also set

```yml

---
after: requestprocessors
---
SilverStripe\Core\Injector\Injector:
  SilverStripe\Control\Middleware\AllowedHostsMiddleware:
    properties:
      AllowedHosts:
        - 'example.com'
        - 'www.example.com'
        - 'subdomain.example.com'
```

OR

```.env
SS_ALLOWED_HOSTS="example.com,www.example.com,subdomain.example.com"
```
