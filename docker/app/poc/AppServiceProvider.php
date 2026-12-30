<?php

namespace App\Providers;

use App\Poc\VaultConfigSynth;
use Illuminate\Support\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    public function register(): void
    {
    }

    public function boot(): void
    {
        app('livewire')->propertySynthesizer(VaultConfigSynth::class);
    }
}
