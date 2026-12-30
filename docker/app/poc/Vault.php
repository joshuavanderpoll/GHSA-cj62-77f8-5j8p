<?php

namespace App\Livewire;

use App\Poc\VaultConfig;
use Livewire\Component;

// Public, server-rendered component. Its $config property uses the vulnerable
// VaultConfigSynth, so its signed snapshot carries whatever the user stored in
// the config verbatim. Nothing here is attacker-specific: it is an ordinary
// component with a custom value-object property.
class Vault extends Component
{
    public VaultConfig $config;

    public function mount()
    {
        $this->config = new VaultConfig(['note' => 'vault ready']);
    }

    public function render()
    {
        return view('livewire.vault');
    }
}
