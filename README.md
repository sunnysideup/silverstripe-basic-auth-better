# Basic Auth Better and more Secure

[![Build Status](https://github.com/sunnysideup/silverstripe-basic-auth-better/actions/workflows/build.yml/badge.svg)](https://github.com/sunnysideup/silverstripe-basic-auth-better/actions/workflows/build.yml)
[![Scrutinizer Code Quality](https://scrutinizer-ci.com/g/sunnysideup/silverstripe-basic-auth-better/badges/quality-score.png?b=master)](https://scrutinizer-ci.com/g/sunnysideup/silverstripe-basic-auth-better/?branch=master)
[![codecov.io](https://codecov.io/github/sunnysideup/silverstripe-basic-auth-better/coverage.svg?branch=master)](https://codecov.io/github/sunnysideup/silverstripe-basic-auth-better?branch=master)

[![Latest Stable Version](https://poser.pugx.org/sunnysideup/basic-auth-better/version)](https://packagist.org/packages/sunnysideup/basic-auth-better)
[![License](https://poser.pugx.org/sunnysideup/basic-auth-better/license)](https://packagist.org/packages/sunnysideup/basic-auth-better)
[![Monthly Downloads](https://poser.pugx.org/sunnysideup/basic-auth-better/d/monthly)](https://packagist.org/packages/sunnysideup/basic-auth-better)

## TL;DR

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

    # your own rules, added just before everything else is sent to index.php.
    # Example: serve a cached home page (a static file) instead of building it with PHP.
    extra_htaccess_lines:
        - 'RewriteCond %{DOCUMENT_ROOT}/cache/index.html -f'
        - 'RewriteCond %{REQUEST_METHOD} ^(GET|HEAD)$'
        - 'RewriteCond %{REQUEST_URI} ^/$'
        - 'RewriteRule ^ cache/index.html [L]'

    # Requests from 127.0.0.1 / ::1 do not need to log in.
    # Set to false if a reverse proxy runs on the same server as Apache
    # (every visitor would then look like 127.0.0.1 and nobody would need to log in).
    excluded_from_basic_auth_loopback: true

    # URL paths (and everything below them) that do not need to log in.
    # Use this for endpoints that check their own Authorization header (e.g. a Bearer key),
    # because basic auth uses the same header and the two cannot be sent together.
    excluded_from_basic_auth_paths:
        - /api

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

### Also set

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

## Requirements

See [composer.json](composer.json) for details.

### Suggested modules

See [composer.json](composer.json) for details.

## Installation

```shell
composer require sunnysideup/basic-auth-better
```

### Configuration

In the `_config` folder you will find the `basic-auth-better.yml.example`
file that shows options for the configuration of this module.

We recommend that you:

1. copy these `basic-auth-better.yml.example` files into your
   `app/_config` folder (where available - otherwise search for `private static $` in the module to see what can be configured)
2. remove the .example extension,
3. delete the lines you do not care about, and
4. adjust the configurations that you would like to use.

## Contributing

We welcome any contributions.
See [CONTRIBUTING.md](CONTRIBUTING.md) for more details.

## Paid assistance

You can pay us to create an improved / adapted version of this module for your own projects.
Please contact us if you like to find out more: [www.sunnysideup.co.nz](https://www.sunnysideup.co.nz).
For example, we can write tests for this module.

## Author

Sunny Side Up Ltd.

## Looking for Silverstripe Modules?

To find other modules, please visit [ssmods.com](https://ssmods.com/).
