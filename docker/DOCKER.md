# Docker Lab: GHSA-cj62-77f8-5j8p

Three Laravel 12 apps for testing the Livewire snapshot type-confusion exploit locally.

| Port | Service | Livewire | Session driver | Purpose |
|------|---------|----------|----------------|---------|
| 8888 | app | 4.4.13 | database | Vulnerable (disclosure only) |
| 8889 | patched | 4.4.14 | database | Patched (should not be exploitable) |
| 8890 | cookie | 4.4.13 | cookie | Vulnerable (full RCE chain) |

Each app has one stock `WithPagination` component on the home page.

## Building & Running

Build and start all three:

```bash
docker compose up -d --build
```

Rebuild from scratch (removes volumes):

```bash
docker compose down -v --remove-orphans
docker compose build --no-cache
docker compose up -d
```

Stop and clean up:

```bash
docker compose down -v
```

## Testing

```bash
# Disclosure on vulnerable target
python3 ../GHSA-cj62-77f8-5j8p.py --check http://localhost:8888

# Full RCE on cookie-session target
python3 ../GHSA-cj62-77f8-5j8p.py --command "id" http://localhost:8890

# Patched target (not vulnerable)
python3 ../GHSA-cj62-77f8-5j8p.py --check http://localhost:8889
```

## Notes

- All services bind to `127.0.0.1` only
- The `APP_KEY` is a dummy value for lab use
- The cookie service uses `SESSION_DRIVER=cookie` to enable the RCE escalation path
- Database session apps (8888, 8889) will show the key disclosure but RCE will not work (by design)
