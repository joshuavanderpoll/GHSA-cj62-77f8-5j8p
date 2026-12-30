# GHSA-cj62-77f8-5j8p: Livewire snapshot type confusion

Lab, proof-of-concept and analysis for the Laravel Livewire vulnerability
[GHSA-cj62-77f8-5j8p](https://github.com/livewire/livewire/security/advisories/GHSA-cj62-77f8-5j8p)
(Livewire `>= 4.3.2, < 4.4.14`, fixed in 4.4.14).

Full write-up: **[Laravel Livewire RCE: Root Cause, Stock Route and Lab PoC](https://hackindex.io/research/laravel-livewire-rce-snapshot-type-confusion)**.

Livewire reads user data inside its own signed snapshot as type information, and
that data decides which PHP class the server creates. An unauthenticated visitor
reaches it through any public component that uses `WithPagination`. This repo
reproduces, over HTTP on a **stock** Laravel app, an unauthenticated `APP_KEY`
disclosure: the server is made to build an `Illuminate\Support\LazyCollection`,
its public `source` is pointed at `phpinfo`, and the JSON encoder invokes it, so
`phpinfo()` writes `$_SERVER` (including `APP_KEY`) into the response.

> For authorized security research and defensive testing only. The lab binds to
> `127.0.0.1`. Do not point the exploit at anything you do not own.

## Layout

```
GHSA-cj62-77f8-5j8p.py   HTTP proof-of-concept: discloses APP_KEY, and with --command runs a command
docker/                  Three default Laravel 12 apps, each one ordinary WithPagination component:
                         8888 Livewire 4.4.13 (vulnerable), 8889 4.4.14 (patched),
                         8890 4.4.13 with cookie sessions (shows the APP_KEY-to-RCE escalation)
```

## Quick start

Requirements: Docker with the Compose plugin, Python 3 (standard library only;
`--command` also needs the `openssl` binary).

```bash
# 1. Build and start the apps
cd docker
docker compose up -d --build
# vulnerable -> http://localhost:8888 , patched -> http://localhost:8889
# cookie-session variant -> http://localhost:8890
cd ..

# 2. Disclose APP_KEY over HTTP (lab only)
python3 GHSA-cj62-77f8-5j8p.py http://localhost:8888
```

Expected: the key is read from the vulnerable app and refused by the patched one.

```text
[+] http://localhost:8888 is VULNERABLE
[+] APP_KEY disclosed over HTTP: base64:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=

$ python3 GHSA-cj62-77f8-5j8p.py http://localhost:8889
[-] http://localhost:8889: not vulnerable, or no WithPagination component found (try --path)
```

`--path /page` points at the page that shows the pagination when the home page
does not link to it; `--json` prints a machine-readable result.

### Command execution (cookie-session targets)

With `--command`, the tool escalates the disclosed key to unauthenticated command
execution. This works only when the app keeps its session in the cookie
(`SESSION_DRIVER=cookie`, or `EncryptCookies::$serialize=true`), which the `8890`
lab app does and the default apps do not.

```text
$ python3 GHSA-cj62-77f8-5j8p.py http://localhost:8890 --command "id"
[+] http://localhost:8890 is VULNERABLE
[+] APP_KEY disclosed over HTTP: base64:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=
[+] command executed over HTTP ('id'):
      uid=0(root) gid=0(root) groups=0(root)

$ python3 GHSA-cj62-77f8-5j8p.py http://localhost:8888 --command "id"
[+] http://localhost:8888 is VULNERABLE
[+] APP_KEY disclosed over HTTP: base64:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=
[-] command did not run: target is not using cookie sessions, ...
```

`--cookie-name NAME` sets the session cookie name when auto-detection is wrong.

This step is **not** a Livewire gadget. The Livewire flaw only discloses the
`APP_KEY`; turning the key into code execution is the known Laravel object-injection
route (the [CVE-2024-55556](https://www.rapid7.com/db/vulnerabilities/cve-2024-55556/)
and CVE-2018-15133 lineage): a forged, encrypted session cookie carrying a
`Laravel\SerializableClosure\Serializers\Native` payload is unserialized on read
(equivalent to a phpggc `Laravel/RCE` chain, built inline so no phpggc is needed).
The key is already enough to decrypt data, forge sessions and sign anything the app
signs, so rotate it whatever the session driver.

## How it works

1. **Entry.** An update is sent as a form whose multipart boundary contains
   `/json`, so Livewire treats it as JSON while Laravel still parses the uploaded
   file. `setPage` parks that file object in the paginator list.
2. **Sign a type.** In the same request, `getPage` looks a page number up in the
   URL from the visitor-controlled `Referer`, and lays the found value on the file
   object. Because a file object is returned unwrapped, the server signs the
   visitor's type tag `{"s":"elcln","class":"Illuminate\\Support\\LazyCollection"}`
   exactly as provided.
3. **Make the class.** A later update trusts the signed type and calls
   `EloquentCollectionSynth`, which runs `new $class()` without checking the class
   is an Eloquent collection. `LazyCollection` is created, empty.
4. **Set its source.** `getPage('…​.source')` makes `BaseUrl` read
   `?…[source]=phpinfo` from the `Referer` and set the public `source` property;
   the object is returned in `effects.returns`.
5. **Call it.** Encoding the response as JSON, `LazyCollection::jsonSerialize()`
   calls `all()`, which calls `source()` when it is callable. `phpinfo()` runs and
   writes its page, with `APP_KEY`, into the response.

## The fix

Upgrade to Livewire 4.4.14 or later:

```bash
composer update livewire/livewire --with-dependencies
```

4.4.14 adds a `hydratesChildren()` guard in `getMetaForPath()`, type-checks the
Eloquent-collection synthesizer, and requires a real JSON content type on the
update endpoint. If an app ran an affected version while reachable, rotate
`APP_KEY` and the credentials stored in configuration (database, mail, services).

## Credits

Vulnerability found and reported by kryzi
([@lukmanazri](https://github.com/lukmanazri)) and
[@vicevirus](https://github.com/vicevirus). This repository is an independent lab
and analysis by [HackIndex](https://hackindex.io) Research.
