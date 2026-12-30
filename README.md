# GHSA-cj62-77f8-5j8p: Livewire snapshot type-confusion RCE

Lab, proof-of-concept and analysis for the Laravel Livewire vulnerability
[GHSA-cj62-77f8-5j8p](https://github.com/livewire/livewire/security/advisories/GHSA-cj62-77f8-5j8p)
(Livewire `>= 4.3.2, < 4.4.14`, fixed in 4.4.14).

Full write-up: **[Laravel Livewire RCE: Root Cause, Stock Route and Lab PoC](https://hackindex.io/research/laravel-livewire-rce-snapshot-type-confusion)**.

Livewire read user data inside its own signed snapshot as type information, and
that data decided which PHP class the server created. An unauthenticated
attacker can reach it through a public component that uses `WithPagination`.
This repo reproduces the type confusion over HTTP with a custom synthesizer.

> For authorized security research and defensive testing only. The lab binds to
> `127.0.0.1`. Do not point the exploit at anything you do not own.

## Layout

```
docker/     Two identical Laravel 12 apps, Livewire 4.4.13 (vulnerable) and 4.4.14 (patched)
exploit/    HTTP proof-of-concept: instantiates an attacker-chosen class over HTTP
```

## Quick start

Requirements: Docker with the Compose plugin, Python 3 (standard library only).

```bash
# 1. Build and start both apps
cd docker
docker compose up -d --build
# vulnerable -> http://localhost:8888 , patched -> http://localhost:8889
cd ..

# 2. Prove arbitrary class instantiation over HTTP (lab only)
python3 exploit/GHSA-cj62-77f8-5j8p.py --command "id; whoami"
```

Expected: the exploit gets an out-of-band callback from `http://localhost:8888`
(class instantiated) and nothing from `http://localhost:8889` (patched).

```text
[*] vulnerable (http://localhost:8888) command: 'id; whoami'
    Phase 1 (plant):   HTTP 200
    Phase 2 (trigger): HTTP 200
    Out-of-band callback received, command output:
      uid=0(root) gid=0(root) groups=0(root)
      root

[*] patched (http://localhost:8889) command: 'id; whoami'
    No callback: class was not instantiated
```

## What is proven

- **In this repo:** attacker-chosen class creation over HTTP, without the
  `APP_KEY`. The lab uses a custom synthesizer and a `CommandGadget` test class.
- **Tested, not included:** the stock `WithPagination` route. See the blog post.
- **Not reproduced:** `APP_KEY` disclosure and code execution on a stock app. The
  advisory says both are possible. Treat every affected app as exploitable.

## The fix

Upgrade to Livewire 4.4.14 or later:

```bash
composer update livewire/livewire --with-dependencies
```

4.4.14 adds a `hydratesChildren()` guard in `getMetaForPath()`, type-checks the
Eloquent-collection synthesizer, and requires a real JSON content type on the
update endpoint.

## Credits

Vulnerability found and reported by kryzi
([@lukmanazri](https://github.com/lukmanazri)) and
[@vicevirus](https://github.com/vicevirus). This repository is an independent
analysis of the public patch by [HackIndex](https://hackindex.io) Research.
