<?php

namespace App\Poc;

// A plain value object that holds a free-form array. Stands in for the kind of
// custom "settings" or "metadata" property real Livewire apps expose and let the
// user edit. The point is that its synth stores the array verbatim.
class VaultConfig
{
    public function __construct(public array $items = [])
    {
    }
}
