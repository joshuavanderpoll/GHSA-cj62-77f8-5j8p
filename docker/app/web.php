<?php

use Illuminate\Support\Facades\Route;

// The only route. The vulnerable Vault component renders here, server-side, and
// its signed snapshot is all the external exploit needs. There is no helper
// endpoint: command output leaves the server out-of-band, as in a real attack.
Route::get('/', function () {
    return view('vault-page');
});
