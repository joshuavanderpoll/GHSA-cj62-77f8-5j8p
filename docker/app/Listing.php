<?php

namespace App\Livewire;

use App\Models\User;
use Livewire\Attributes\Layout;
use Livewire\Component;
use Livewire\WithPagination;

// A plain paginated list. WithPagination adds the public `paginators` property
// whose signed snapshot the exploit needs; there is no custom synthesizer and no
// attacker-specific code anywhere in this component.
#[Layout('components.layouts.app')]
class Listing extends Component
{
    use WithPagination;

    public function render()
    {
        return view('livewire.listing', [
            'users' => User::query()->orderBy('id')->paginate(3),
        ]);
    }
}
