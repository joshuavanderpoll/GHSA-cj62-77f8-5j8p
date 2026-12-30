<?php

use App\Livewire\Listing;
use Illuminate\Support\Facades\Route;

// One public page. Its Livewire component uses WithPagination, which is the only
// precondition the vulnerability needs. Nothing here is attacker-specific: it is
// an ordinary paginated list, the shape found on countless Laravel sites.
Route::get('/', Listing::class);
