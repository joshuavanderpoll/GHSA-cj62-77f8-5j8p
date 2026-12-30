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

# Create Laravel project
RUN composer create-project laravel/laravel:^12.0 . --prefer-dist --no-interaction

ARG LIVEWIRE_VERSION=4.4.13

# Disable Composer security advisory blocking (intentionally installing vulnerable version for lab)
RUN composer config policy.advisories.block false && \
    composer require livewire/livewire:${LIVEWIRE_VERSION} --no-interaction

# Copy app files
COPY app/ /var/www/html/docker-app/

# Vulnerable-pattern Vault component, its value object, synth and lab gadget
RUN cp /var/www/html/docker-app/web.php routes/web.php && \
    mkdir -p app/Livewire app/Poc resources/views/livewire && \
    cp /var/www/html/docker-app/poc/Vault.php app/Livewire/Vault.php && \
    cp /var/www/html/docker-app/poc/VaultConfig.php app/Poc/VaultConfig.php && \
    cp /var/www/html/docker-app/poc/VaultConfigSynth.php app/Poc/VaultConfigSynth.php && \
    cp /var/www/html/docker-app/poc/CommandGadget.php app/Poc/CommandGadget.php && \
    cp /var/www/html/docker-app/poc/AppServiceProvider.php app/Providers/AppServiceProvider.php && \
    cp /var/www/html/docker-app/poc/vault.blade.php resources/views/livewire/vault.blade.php && \
    cp /var/www/html/docker-app/poc/vault-page.blade.php resources/views/vault-page.blade.php

# Database holds Laravel's session table (needed for the CSRF token the exploit uses)
RUN touch database/database.sqlite && \
    php artisan migrate --force

# Clean up temp files
RUN rm -rf /var/www/html/docker-app

EXPOSE 8000

CMD ["php", "artisan", "serve", "--host=0.0.0.0", "--port=8000"]
