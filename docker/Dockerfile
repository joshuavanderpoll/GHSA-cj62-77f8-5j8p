FROM php:8.3-cli

RUN apt-get update && apt-get install -y \
    unzip \
    git \
    curl \
    sqlite3 \
    libsqlite3-dev \
    && docker-php-ext-install pdo_sqlite \
    && rm -rf /var/lib/apt/lists/*

COPY --from=composer:2 /usr/bin/composer /usr/bin/composer

WORKDIR /var/www/html

# A default Laravel 12 application, nothing added beyond Livewire itself.
RUN composer create-project laravel/laravel:^12.0 . --prefer-dist --no-interaction

ARG LIVEWIRE_VERSION=4.4.13

# The lab intentionally installs a vulnerable Livewire, so allow the advisory.
RUN composer config policy.advisories.block false && \
    composer require livewire/livewire:${LIVEWIRE_VERSION} --no-interaction

# Pin the lab environment in .env so it is the single source of truth: a fixed
# APP_KEY (what the exploit discloses), production mode and debug off, matching a
# real deployment. The disclosure works even with debug disabled. SESSION_DRIVER
# defaults to database (the Laravel default); the `cookie` lab service overrides
# it to show the APP_KEY-to-RCE escalation, which only applies to cookie sessions.
ARG SESSION_DRIVER=database
RUN sed -i \
        -e 's#^APP_ENV=.*#APP_ENV=production#' \
        -e 's#^APP_DEBUG=.*#APP_DEBUG=false#' \
        -e 's#^APP_KEY=.*#APP_KEY=base64:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=#' \
        -e "s#^SESSION_DRIVER=.*#SESSION_DRIVER=${SESSION_DRIVER}#" \
        .env

# A single stock WithPagination component and its views. No custom synthesizer,
# no gadget: this is an ordinary paginated list.
COPY app/ /var/www/html/lab-app/
RUN cp /var/www/html/lab-app/web.php routes/web.php && \
    mkdir -p app/Livewire resources/views/livewire resources/views/components/layouts && \
    cp /var/www/html/lab-app/Listing.php app/Livewire/Listing.php && \
    cp /var/www/html/lab-app/listing.blade.php resources/views/livewire/listing.blade.php && \
    cp /var/www/html/lab-app/layout.blade.php resources/views/components/layouts/app.blade.php && \
    rm -rf /var/www/html/lab-app

# Migrate (Laravel 12 uses the database session driver, so the sessions table is
# needed for the CSRF token the exploit reads) and seed a few rows so the list
# paginates and the page carries a paginators snapshot.
RUN touch database/database.sqlite && \
    php artisan migrate --force && \
    php artisan tinker --execute="App\Models\User::factory()->count(10)->create();"

EXPOSE 8000

CMD ["php", "artisan", "serve", "--host=0.0.0.0", "--port=8000"]
