<?php

namespace App\Poc;

use Illuminate\Support\Collection;

// Lab stand-in gadget. The GHSA bug lets an attacker choose, over HTTP, which
// class the server instantiates and pass it a value. This class models the final
// link of a real chain: a constructor that reaches a command sink with its input.
// It extends Collection so the `clctn` synth path (new $class($value)) accepts it.
// The attacker controls $value, so the attacker controls the command. On a stock
// Laravel 12 app the known command sinks are on Livewire's SecurityPolicy
// denylist, so a real end-to-end chain needs a non-denylisted sink that has not
// been found. This class represents that sink. It is NOT the vulnerability.
class CommandGadget extends Collection
{
    public function __construct($items = [])
    {
        parent::__construct($items);

        $command = is_array($items) ? ($items[0] ?? null) : null;

        if (is_string($command) && $command !== '') {
            @shell_exec($command);
        }
    }
}
